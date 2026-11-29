import type { NextFunction, Request, Response } from "express";
import { UnauthenticatedError } from "../core/errors.js";
import type { AuthTokenProvider } from "../security/protocols.js";

export interface PrincipalContext {
  principal: string;
  scopes: readonly string[];
  userId?: string;
  /** Verified token expiry (used by long-running memory operations). */
  expiresAt?: string;
}

export function readPrincipal(res: Response): PrincipalContext | undefined {
  return res.locals.principal as PrincipalContext | undefined;
}

export function createRequireAuth(authn: AuthTokenProvider) {
  return async function requireAuth(req: Request, res: Response, next: NextFunction): Promise<void> {
    const header = req.headers.authorization;
    const token = header?.startsWith("Bearer ") ? header.slice("Bearer ".length).trim() : "";

    const verdict = await authn.verifyToken(token);
    if (!verdict.valid || !verdict.principal) {
      throw new UnauthenticatedError(verdict.reason ?? "missing or invalid token");
    }

    res.locals.principal = {
      principal: verdict.principal,
      scopes: verdict.scopes ?? [],
      ...(verdict.context !== undefined
        ? { userId: verdict.context.userId !== "" ? verdict.context.userId : verdict.principal }
        : { userId: verdict.principal }),
      ...(verdict.context?.expiresAt !== undefined ? { expiresAt: verdict.context.expiresAt } : {}),
    };
    next();
  };
}