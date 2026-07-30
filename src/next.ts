import {
  initKyzenAuth as initBaseAuth,
  type AuthRequestContext,
  type KyzenAuthConfig,
} from './init.js';

type NextRouteContext = any;

export type NextBindingsResolver = (context: {
  request: Request;
  routeContext: NextRouteContext;
}) => Record<string, any> | Promise<Record<string, any>>;

export type NextAuthRouteHandler = (context: {
  request: Request;
  routeContext: NextRouteContext;
  env: Record<string, any>;
  locals: Record<string, any>;
}) => Response | Promise<Response>;

export interface NextAuthInitOptions extends KyzenAuthConfig {
  bindings?: NextBindingsResolver;
}

async function getOpenNextEnv(): Promise<Record<string, any>> {
  const openNextPackage = '@opennextjs/cloudflare';
  try {
    const mod: any = await import(openNextPackage);
    const context = await mod.getCloudflareContext?.();
    const env = context?.env;
    if (env) return env;
  } catch (error: any) {
    throw new Error(
      `[@kuratchi/auth/next] Unable to load Cloudflare env from @opennextjs/cloudflare: ${error?.message ?? String(error)}`
    );
  }
  throw new Error('[@kuratchi/auth/next] getCloudflareContext() did not return an env object.');
}

export function initKuratchiAuth(config: NextAuthInitOptions = {}) {
  return initKyzenAuth(config);
}

export function initKyzenAuth(config: NextAuthInitOptions = {}) {
  const runtime = initBaseAuth(config);

  const resolveContext = async (
    request: Request,
    routeContext: NextRouteContext,
    override?: NextBindingsResolver,
  ): Promise<AuthRequestContext> => {
    const resolver = override ?? config.bindings;
    const env = resolver ? await resolver({ request, routeContext }) : await getOpenNextEnv();
    return {
      request,
      env,
      locals: {},
    };
  };

  return {
    ...runtime,
    route(
      handler: NextAuthRouteHandler,
      routeOptions: { bindings?: NextBindingsResolver } = {},
    ) {
      return async (request: Request, routeContext: NextRouteContext = {}): Promise<Response> => {
        const context = await resolveContext(request, routeContext, routeOptions.bindings);
        const response = await runtime.handle(context, async () =>
          handler({
            request,
            routeContext,
            env: context.env ?? {},
            locals: context.locals ?? {},
          })
        );
        return response as Response;
      };
    },
  };
}
