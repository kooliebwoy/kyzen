export interface AuthRuntimeContext {
  env?: Record<string, any>;
  request?: Request;
  locals?: Record<string, any>;
}

export interface AuthRequestMetadata {
  ip: string | null;
  userAgent: string | null;
}

export type AuthRuntimeResolver = () => AuthRuntimeContext | null | undefined;

const AUTH_RUNTIME_CONTEXT_KEY = '__koze_auth_context__';

function defaultResolver(): AuthRuntimeContext | null {
  const bound = (globalThis as any)[AUTH_RUNTIME_CONTEXT_KEY] as AuthRuntimeContext | undefined;
  if (bound) return bound;

  const kuratchi = (globalThis as any).__koze_context__;
  if (!kuratchi) return null;

  return {
    env: kuratchi.env,
    request: kuratchi.request,
    locals: kuratchi.locals,
  };
}

let runtimeResolver: AuthRuntimeResolver = defaultResolver;

export function setAuthRuntimeResolver(resolver: AuthRuntimeResolver | null | undefined): void {
  runtimeResolver = resolver ?? defaultResolver;
}

export function bindAuthRuntimeContext(context: AuthRuntimeContext): AuthRuntimeContext {
  const bound: AuthRuntimeContext = {
    env: context.env ?? {},
    request: context.request,
    locals: context.locals ?? {},
  };

  (globalThis as any)[AUTH_RUNTIME_CONTEXT_KEY] = bound;
  return bound;
}

export function clearAuthRuntimeContext(): void {
  delete (globalThis as any)[AUTH_RUNTIME_CONTEXT_KEY];
}

export function getAuthRuntimeContext(): {
  env: Record<string, any>;
  request: Request;
  locals: Record<string, any>;
} {
  const resolved = runtimeResolver() ?? {};
  return {
    env: resolved.env ?? {},
    request: resolved.request ?? new Request('http://localhost'),
    locals: resolved.locals ?? {},
  };
}

export function getAuthRuntimeEnv(): Record<string, any> {
  return getAuthRuntimeContext().env;
}

export function getAuthRuntimeRequest(): Request {
  return getAuthRuntimeContext().request;
}

export function getAuthRuntimeLocals(): Record<string, any> {
  return getAuthRuntimeContext().locals;
}

export function getClientIp(): string | null {
  return getAuthRuntimeRequest().headers?.get('cf-connecting-ip') ?? null;
}

export function getUserAgent(): string | null {
  return getAuthRuntimeRequest().headers?.get('user-agent') ?? null;
}

export function getRequestMetadata(): AuthRequestMetadata {
  return {
    ip: getClientIp(),
    userAgent: getUserAgent(),
  };
}
