import request from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../../src/api/app.js";
import { createLogger } from "../../src/core/logger.js";
import {
  FakeMemoryStores,
  FakeRepositories,
  makeMemoryService,
  testSecurity,
} from "../helpers/testkit.js";
import type { MemoryActor } from "../../src/agents/memory.js";

const log = createLogger("silent", false);
const bearer = "Bearer test-token";

function makeApp() {
  const security = testSecurity(log);
  const repos = new FakeRepositories();
  const stores = new FakeMemoryStores();
  const memory = makeMemoryService(security, repos.runs, stores);
  return { app: createApp({ log, security, stores: {}, repos, memory }), repos, stores, memory };
}

describe("knowledge api", () => {
  it("ingests a document and indexes it", async () => {
    const { app, stores } = makeApp();
    const res = await request(app)
      .post("/api/v1/knowledge/documents")
      .set("Authorization", bearer)
      .send({ source: "https://example.test/kb", content: "the quick brown fox jumps over the lazy dog", title: "fox doc" });

    expect(res.status).toBe(201);
    expect(typeof res.body.doc_id).toBe("string");
    expect(res.body.chunk_count).toBeGreaterThan(0);

    expect(stores.documents.documents.length).toBe(1);
    expect(stores.documents.documents[0]!.status).toBe("indexed");
    expect(stores.knowledge.chunks.length).toBe(1);
  });

  it("dedupes identical content", async () => {
    const { app } = makeApp();
    const body = { source: "https://example.test/kb", content: "same content exactly repeated" };

    const first = await request(app).post("/api/v1/knowledge/documents").set("Authorization", bearer).send(body);
    const second = await request(app).post("/api/v1/knowledge/documents").set("Authorization", bearer).send(body);

    expect(first.status).toBe(201);
    expect(second.status).toBe(200);
    expect(second.body.deduped).toBe(true);
    expect(second.body.doc_id).toBe(first.body.doc_id);
  });

  it("rejects ingest without content", async () => {
    const { app } = makeApp();
    const res = await request(app)
      .post("/api/v1/knowledge/documents")
      .set("Authorization", bearer)
      .send({ source: "https://example.test/kb", content: "" });
    expect(res.status).toBe(422);
  });

  it("searches after ingest", async () => {
    const { app } = makeApp();
    await request(app)
      .post("/api/v1/knowledge/documents")
      .set("Authorization", bearer)
      .send({ source: "https://example.test/kb", content: "alpha beta gamma delta epsilon", title: "t" });

    const res = await request(app).get("/api/v1/knowledge/search").set("Authorization", bearer).query({ q: "alpha" });
    expect(res.status).toBe(200);
    expect(res.body.hits.length).toBe(1);
    expect(typeof res.body.hits[0].doc_id).toBe("string");
    expect(typeof res.body.hits[0].score).toBe("number");
  });

  it("rejects search without a query", async () => {
    const { app } = makeApp();
    const res = await request(app).get("/api/v1/knowledge/search").set("Authorization", bearer);
    expect(res.status).toBe(422);
  });

  it("isolates run-scoped documents from the shared knowledge and other runs", async () => {
    const { app, memory } = makeApp();

    const runA = await request(app)
      .post("/api/v1/runs")
      .set("Authorization", bearer)
      .send({ name: "run-a", scope: { targets: ["host-a"] } });
    const runB = await request(app)
      .post("/api/v1/runs")
      .set("Authorization", bearer)
      .send({ name: "run-b", scope: { targets: ["host-b"] } });
    const runAId = runA.body.run_id as string;
    const runBId = runB.body.run_id as string;

    const ingest = async (source: string, content: string, runId?: string) => {
      const res = await request(app)
        .post("/api/v1/knowledge/documents")
        .set("Authorization", bearer)
        .send({ source, content, ...(runId !== undefined ? { run_id: runId } : {}) });
      expect([200, 201]).toContain(res.status);
      return res.body.doc_id as string;
    };

    const sharedDoc = await ingest("shared", "shared alpha knowledge");
    const runADoc = await ingest("run-a", "run-a alpha knowledge", runAId);
    const runBDoc = await ingest("run-b", "run-b alpha knowledge", runBId);

    // A user-level (no run context) search sees shared knowledge only.
    const apiSearch = await request(app)
      .get("/api/v1/knowledge/search")
      .set("Authorization", bearer)
      .query({ q: "alpha" });
    expect(apiSearch.status).toBe(200);
    expect(apiSearch.body.hits.map((hit: { doc_id: string }) => hit.doc_id)).toEqual([sharedDoc]);

    const actor: MemoryActor = {
      kind: "operation",
      principal: "workload:orchestrator",
      userId: "tester",
      runId: runAId,
      agent: "knowledge",
      workload: "orchestrator",
      scopes: ["a2a:tasks/send"],
      approvedActions: ["knowledge.search", "knowledge.index"],
      approvedTargets: [],
    };

    const runASearch = await memory.searchDocuments(actor, { query: "alpha", limit: 10 });
    const runADocIds = runASearch.documents.map((document) => document.docId);
    expect(runADocIds).toContain(sharedDoc);
    expect(runADocIds).toContain(runADoc);
    expect(runADocIds).not.toContain(runBDoc);

    // Indexing another run's document is denied, not silently skipped.
    await expect(memory.indexDocuments(actor, [runBDoc])).rejects.toMatchObject({
      status: 403,
      code: "forbidden",
    });
  });
});