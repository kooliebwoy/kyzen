import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

type TableRow = Record<string, any>;

class InMemoryD1 {
  tables: Record<string, TableRow[]> = {
    users: [],
    sessions: [],
    passwordResets: [],
    emailVerifications: [],
    magicLinks: [],
    oauthAccounts: [],
    activityLog: [],
  };

  prepare(sql: string) {
    const database = this;
    const normalized = sql.replace(/\s+/g, ' ').trim();
    const makeStatement = (params: any[] = []) => ({
      query: normalized,
      bind(...params: any[]) {
        return makeStatement(params);
      },
      async all() {
        return database.execute(normalized, params);
      },
      async first(column?: string) {
        const result = await database.execute(normalized, params);
        const row = result.results[0] ?? null;
        return column && row ? row[column] : row;
      },
      async run() {
        return database.execute(normalized, params);
      },
      async raw() {
        const result = await database.execute(normalized, params);
        return result.results;
      },
    });
    return makeStatement();
  }

  private execute(sql: string, params: any[]) {
    if (/^INSERT INTO /i.test(sql)) return this.insert(sql, params);
    if (/^SELECT /i.test(sql)) return this.select(sql, params);
    if (/^UPDATE /i.test(sql)) return this.update(sql, params);
    if (/^DELETE FROM /i.test(sql)) return this.delete(sql, params);
    return { success: true, results: [] };
  }

  private insert(sql: string, params: any[]) {
    const match = /^INSERT INTO ("?\w+"?) \(([^)]+)\) VALUES \(([^)]+)\)/i.exec(sql);
    if (!match) return { success: true, results: [] };

    const table = cleanIdentifier(match[1]);
    const columns = match[2].split(',').map((column) => cleanIdentifier(column));
    const row: TableRow = {};
    columns.forEach((column, index) => {
      row[column] = params[index];
    });

    this.table(table).push(row);
    return { success: true, results: [], meta: {} };
  }

  private select(sql: string, params: any[]) {
    const table = cleanIdentifier(/FROM ("?\w+"?)/i.exec(sql)?.[1] ?? '');
    if (!table) return { success: true, results: [] };

    let rows = [...this.table(table)];
    const where = /\bWHERE\b (.*?)(?: ORDER BY | LIMIT |$)/i.exec(sql)?.[1];
    if (where) rows = this.filter(rows, where, params);
    if (/\bLIMIT 1\b/i.test(sql)) rows = rows.slice(0, 1);
    return { success: true, results: rows.map((row) => ({ ...row })) };
  }

  private update(sql: string, params: any[]) {
    const match = /^UPDATE ("?\w+"?) SET (.*?) WHERE (.*)$/i.exec(sql);
    if (!match) return { success: true, results: [] };

    const table = cleanIdentifier(match[1]);
    const assignments = match[2].split(',').map((part) => part.trim());
    const updateColumns = assignments
      .map((part) => /^("?\w+"?)\s*=\s*\?/i.exec(part)?.[1])
      .filter(Boolean)
      .map((column) => cleanIdentifier(column as string));
    const whereParams = params.slice(updateColumns.length);
    const rows = this.filter(this.table(table), match[3], whereParams);
    for (const row of rows) {
      updateColumns.forEach((column, index) => {
        row[column] = params[index];
      });
    }
    return { success: true, results: [], meta: {} };
  }

  private delete(sql: string, params: any[]) {
    const match = /^DELETE FROM ("?\w+"?)(?: WHERE (.*))?$/i.exec(sql);
    if (!match) return { success: true, results: [] };

    const tableName = cleanIdentifier(match[1]);
    const table = this.table(tableName);
    if (!match[2]) {
      table.length = 0;
      return { success: true, results: [], meta: {} };
    }

    const matches = new Set(this.filter(table, match[2], params));
    this.tables[tableName] = table.filter((row) => !matches.has(row));
    return { success: true, results: [], meta: {} };
  }

  private filter(rows: TableRow[], whereSql: string, params: any[]) {
    const clauses = whereSql
      .replace(/^\((.*)\)$/u, '$1')
      .split(/\s+AND\s+/i)
      .map((clause) => clause.replace(/[()]/g, '').trim())
      .filter(Boolean);

    return rows.filter((row) => {
      let paramIndex = 0;
      for (const clause of clauses) {
        if (/^deletedAt IS NULL$/i.test(clause)) continue;

        const eq = /^("?\w+"?) = \?$/i.exec(clause);
        if (eq) {
          if (row[cleanIdentifier(eq[1])] !== params[paramIndex++]) return false;
          continue;
        }

        const isNull = /^("?\w+"?) IS NULL$/i.exec(clause);
        if (isNull) {
          if (row[cleanIdentifier(isNull[1])] != null) return false;
          continue;
        }
      }
      return true;
    });
  }

  private table(name: string) {
    if (!this.tables[name]) this.tables[name] = [];
    return this.tables[name];
  }
}

function cleanIdentifier(value: string) {
  return value.trim().replace(/^"|"$/g, '');
}

class MockOrgStub {
  users: TableRow[] = [];
  sessions: TableRow[] = [];
  passwordResets: TableRow[] = [];
  calls: string[] = [];

  async createUser(input: TableRow) {
    this.calls.push('createUser');
    const user = {
      id: crypto.randomUUID(),
      email: String(input.email).toLowerCase(),
      name: input.name ?? null,
      passwordHash: input.passwordHash ?? null,
      role: input.role ?? 'member',
      emailVerified: input.emailVerified ?? null,
    };
    this.users.push(user);
    return { ...user };
  }

  async getUserByEmail(email: string) {
    this.calls.push('getUserByEmail');
    const user = this.users.find((row) => row.email === email.toLowerCase());
    return user ? { ...user } : null;
  }

  async getUserById(id: string) {
    this.calls.push('getUserById');
    const user = this.users.find((row) => row.id === id);
    return user ? { ...user } : null;
  }

  async createSession(input: TableRow) {
    this.calls.push('createSession');
    this.sessions.push({
      sessionToken: input.sessionToken,
      userId: input.userId,
      expires: input.expires,
    });
  }

  async getSession(sessionToken: string) {
    this.calls.push('getSession');
    const session = this.sessions.find((row) => row.sessionToken === sessionToken);
    if (!session || Number(session.expires) < Date.now()) return null;
    const user = this.users.find((row) => row.id === session.userId);
    return user ? { session: { ...session }, user: { ...user } } : null;
  }

  async deleteSession(sessionToken: string) {
    this.calls.push('deleteSession');
    this.sessions = this.sessions.filter((row) => row.sessionToken !== sessionToken);
  }

  async createPasswordReset(input: TableRow) {
    this.calls.push('createPasswordReset');
    this.passwordResets = this.passwordResets.filter((row) => row.userId !== input.userId);
    this.passwordResets.push({
      userId: input.userId,
      tokenHash: input.tokenHash,
      expiresAt: input.expiresAt,
    });
  }

  async completePasswordReset(input: TableRow) {
    this.calls.push('completePasswordReset');
    const reset = this.passwordResets.find((row) => row.tokenHash === input.tokenHash);
    if (!reset) throw new Error('Invalid or expired reset link');
    if (reset.expiresAt < Date.now()) {
      this.passwordResets = this.passwordResets.filter((row) => row.tokenHash !== input.tokenHash);
      throw new Error('This reset link has expired. Please request a new one.');
    }

    const user = this.users.find((row) => row.id === reset.userId);
    if (!user) {
      this.passwordResets = this.passwordResets.filter((row) => row.tokenHash !== input.tokenHash);
      throw new Error('This account is not eligible for password reset.');
    }

    user.passwordHash = input.passwordHash;
    this.sessions = this.sessions.filter((row) => row.userId !== reset.userId);
    this.passwordResets = this.passwordResets.filter((row) => row.userId !== reset.userId);
    return { userId: reset.userId };
  }

  async markEmailVerified(userId: string) {
    this.calls.push('markEmailVerified');
    const user = this.users.find((row) => row.id === userId);
    if (user) user.emailVerified = Date.now();
  }

  async completeInvite(input: TableRow) {
    this.calls.push('completeInvite');
    const user = this.users.find((row) => row.id === input.userId);
    if (user) {
      user.passwordHash = input.passwordHash;
      user.emailVerified = Date.now();
      if (input.name) user.name = input.name;
    }
  }
}

class MockOrgNamespace {
  stubs = new Map<string, MockOrgStub>();

  idFromName(name: string) {
    return name;
  }

  get(id: string) {
    if (!this.stubs.has(id)) this.stubs.set(id, new MockOrgStub());
    return this.stubs.get(id)!;
  }
}

function form(values: Record<string, string>) {
  const data = new FormData();
  for (const [key, value] of Object.entries(values)) data.set(key, value);
  return data;
}

async function createFixture(options: {
  credentials?: Record<string, any>;
  magicLinks?: Record<string, any>;
  oneTime?: Record<string, any>;
  oauth?: Record<string, any>;
  organizations?: Record<string, any>;
  env?: Record<string, any>;
} = {}) {
  vi.resetModules();
  const auth = await import('../src/index.js');
  const { initKuratchiAuth } = await import('../src/init.js');

  const db = new InMemoryD1();
  const env = { AUTH_SECRET: 'test-secret-with-enough-entropy', DB: db, ...options.env };
  const runtime = initKuratchiAuth({
    cookieName: 'sid',
    credentials: {
      binding: 'DB',
      minPasswordLength: 8,
      sessionDuration: 60 * 60 * 1000,
      signInRedirect: '/dashboard',
      signOutRedirect: '/auth/signin',
      signUpRedirect: '/welcome',
      requireEmailVerified: false,
      sendVerificationEmail: undefined,
      sendWelcomeEmail: undefined,
      sendInviteEmail: undefined,
      ...options.credentials,
    },
    magicLinks: options.magicLinks,
    oneTime: options.oneTime,
    oauth: options.oauth,
    organizations: options.organizations,
  });

  function bind(url = 'https://app.example.com/auth', cookie?: string) {
    const request = new Request(url, {
      headers: cookie ? { cookie } : undefined,
    });
    const locals: Record<string, any> = {};
    runtime.initialize({ request, env, locals });
    return { request, env, locals };
  }

  return { ...auth, db, env, runtime, bind };
}

describe('Better Auth-inspired credentials parity', () => {
  beforeEach(() => {
    vi.useRealTimers();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('stores normalized emails and rejects duplicate signup with different casing', async () => {
    const { signUp, db, bind } = await createFixture();
    bind();

    await signUp({
      formData: form({
        email: 'Test.User@Example.COM',
        password: 'password123',
        name: 'Test User',
      }),
    });

    expect(db.tables.users[0].email).toBe('test.user@example.com');

    await expect(signUp({
      formData: form({
        email: 'TEST.USER@example.com',
        password: 'password123',
        name: 'Second User',
      }),
    })).rejects.toThrow('An account with this email already exists');
  });

  it('enforces minimum password length during signup', async () => {
    const { signUp, bind } = await createFixture({ credentials: { minPasswordLength: 10 } });
    bind();

    await expect(signUp({
      formData: form({
        email: 'short@example.com',
        password: 'short',
        name: 'Short Password',
      }),
    })).rejects.toThrow('Password must be at least 10 characters');
  });

  it('signs in with email casing different from signup', async () => {
    const { signUp, signIn, db, bind } = await createFixture();
    bind();

    await signUp({
      formData: form({
        email: 'Mixed.Case@Example.COM',
        password: 'password123',
        name: 'Mixed Case',
      }),
    });

    const context = bind('https://app.example.com/auth/signin');
    await signIn({
      formData: form({
        email: 'MIXED.CASE@example.com',
        password: 'password123',
      }),
    });

    expect(db.tables.sessions).toHaveLength(1);
    expect(context.locals.__redirectTo).toBe('/dashboard');
    expect(context.locals.__setCookieHeaders[0]).toContain('sid=');
  });

  it('rejects invalid passwords without creating a session', async () => {
    const { signUp, signIn, db, bind } = await createFixture();
    bind();
    await signUp({
      formData: form({
        email: 'wrong-password@example.com',
        password: 'password123',
        name: 'Wrong Password',
      }),
    });

    bind('https://app.example.com/auth/signin');
    await expect(signIn({
      formData: form({
        email: 'wrong-password@example.com',
        password: 'not-password123',
      }),
    })).rejects.toThrow('Invalid email or password');

    expect(db.tables.sessions).toHaveLength(0);
  });

  it('rejects unverified users when requireEmailVerified is enabled', async () => {
    const { signUp, signIn, bind } = await createFixture({
      credentials: {
        requireEmailVerified: true,
        sendVerificationEmail: async () => {},
      },
    });
    bind();

    await signUp({
      formData: form({
        email: 'verify-first@example.com',
        password: 'password123',
        name: 'Verify First',
      }),
    });

    bind('https://app.example.com/auth/signin');
    await expect(signIn({
      formData: form({
        email: 'verify-first@example.com',
        password: 'password123',
      }),
    })).rejects.toThrow('Please verify your email before signing in.');
  });

  it('honors custom auth secret env bindings from middleware config', async () => {
    const { signUp, db } = await createFixture();

    const { initKuratchiAuth } = await import('../src/init.js');
    const runtime = initKuratchiAuth({
      cookieName: 'sid',
      secretEnvKey: 'CUSTOM_AUTH_SECRET',
      credentials: {
        binding: 'DB',
        minPasswordLength: 8,
      },
    });
    const locals: Record<string, any> = {};
    runtime.initialize({
      request: new Request('https://app.example.com/auth/signup'),
      env: {
        DB: db,
        CUSTOM_AUTH_SECRET: 'custom-secret-with-enough-entropy',
      },
      locals,
    });

    await signUp({
      formData: form({
        email: 'custom-secret@example.com',
        password: 'password123',
        name: 'Custom Secret',
      }),
    });

    expect(db.tables.users[0].email).toBe('custom-secret@example.com');
    expect(db.tables.users[0].passwordHash).toEqual(expect.any(String));
  });
});

describe('Better Auth-inspired OAuth parity', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('starts OAuth by redirecting to the provider with signed state', async () => {
    const { startOAuth, verifyState, bind } = await createFixture({
      oauth: {
        providers: {
          github: { clientId: 'github-client', clientSecret: 'github-secret' },
        },
        loginRedirect: '/after-oauth',
      },
    });
    const context = bind('https://app.example.com/auth/oauth');

    await startOAuth({
      formData: form({ provider: 'github' }),
    });

    const redirect = new URL(context.locals.__redirectTo);
    expect(redirect.origin + redirect.pathname).toBe('https://github.com/login/oauth/authorize');
    expect(redirect.searchParams.get('client_id')).toBe('github-client');
    expect(redirect.searchParams.get('redirect_uri')).toBe('https://app.example.com/auth/oauth/github/callback');
    expect(redirect.searchParams.get('scope')).toContain('read:user');

    const state = await verifyState('test-secret-with-enough-entropy', redirect.searchParams.get('state')!);
    expect(state).toMatchObject({
      provider: 'github',
      redirectTo: '/after-oauth',
    });
  });

  it('rejects unknown OAuth providers before redirecting', async () => {
    const { startOAuth, bind } = await createFixture({
      oauth: {
        providers: {
          github: { clientId: 'github-client', clientSecret: 'github-secret' },
        },
      },
    });
    bind('https://app.example.com/auth/oauth');

    await expect(startOAuth({
      formData: form({ provider: 'not-real' }),
    })).rejects.toThrow("OAuth provider 'not-real' not configured.");
  });

  it('returns stable callback errors for missing or invalid state', async () => {
    const { handleOAuthCallback, bind } = await createFixture({
      oauth: {
        providers: {
          github: { clientId: 'github-client', clientSecret: 'github-secret' },
        },
      },
    });

    bind('https://app.example.com/auth/oauth/github/callback');
    await expect(handleOAuthCallback()).resolves.toEqual({
      error: 'Missing code or state parameter',
    });

    bind('https://app.example.com/auth/oauth/github/callback?code=abc&state=invalid');
    await expect(handleOAuthCallback()).resolves.toEqual({
      error: 'Invalid or expired state',
    });
  });

  it('creates a verified OAuth user, links encrypted account tokens, and creates a session', async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === 'https://github.com/login/oauth/access_token') {
        return Response.json({
          access_token: 'github-access-token',
          refresh_token: 'github-refresh-token',
        });
      }
      if (url === 'https://api.github.com/user') {
        return Response.json({
          id: 123,
          email: 'OAuth.User@Example.COM',
          name: 'OAuth User',
          avatar_url: 'https://example.com/avatar.png',
        });
      }
      return new Response('not found', { status: 404 });
    });
    vi.stubGlobal('fetch', fetchMock);

    const { handleOAuthCallback, signState, decryptValue, db, bind } = await createFixture({
      oauth: {
        providers: {
          github: { clientId: 'github-client', clientSecret: 'github-secret' },
        },
        loginRedirect: '/after-oauth',
      },
    });
    const state = await signState('test-secret-with-enough-entropy', {
      provider: 'github',
      redirectTo: '/after-oauth',
      ts: Date.now(),
      n: 'nonce',
    });

    const context = bind(`https://app.example.com/auth/oauth/github/callback?code=auth-code&state=${encodeURIComponent(state)}`);
    await expect(handleOAuthCallback()).resolves.toEqual({
      success: true,
      redirectTo: '/after-oauth',
    });

    expect(db.tables.users).toHaveLength(1);
    expect(db.tables.users[0]).toMatchObject({
      id: expect.any(String),
      email: 'oauth.user@example.com',
      name: 'OAuth User',
      role: 'user',
      image: 'https://example.com/avatar.png',
      emailVerified: expect.any(Number),
    });
    expect(db.tables.oauthAccounts).toHaveLength(1);
    expect(db.tables.oauthAccounts[0]).toMatchObject({
      id: expect.any(String),
      userId: db.tables.users[0].id,
      provider: 'github',
      providerAccountId: '123',
    });
    expect(db.tables.oauthAccounts[0].accessToken).not.toBe('github-access-token');
    await expect(decryptValue('test-secret-with-enough-entropy', db.tables.oauthAccounts[0].accessToken)).resolves.toBe('github-access-token');
    await expect(decryptValue('test-secret-with-enough-entropy', db.tables.oauthAccounts[0].refreshToken)).resolves.toBe('github-refresh-token');
    expect(db.tables.sessions[0]).toMatchObject({
      userId: db.tables.users[0].id,
      expires: expect.any(Number),
    });
    expect(context.locals.__redirectTo).toBe('/after-oauth');
    expect(context.locals.__setCookieHeaders[0]).toContain('sid=');
  });

  it('rejects OAuth profiles without an email before creating auth records', async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === 'https://oauth2.googleapis.com/token') {
        return Response.json({ access_token: 'google-access-token' });
      }
      if (url === 'https://www.googleapis.com/oauth2/v2/userinfo') {
        return Response.json({
          id: 'google-123',
          name: 'No Email User',
        });
      }
      return new Response('not found', { status: 404 });
    });
    vi.stubGlobal('fetch', fetchMock);

    const { handleOAuthCallback, signState, db, bind } = await createFixture({
      oauth: {
        providers: {
          google: { clientId: 'google-client', clientSecret: 'google-secret' },
        },
      },
    });
    const state = await signState('test-secret-with-enough-entropy', {
      provider: 'google',
      redirectTo: '/dashboard',
      ts: Date.now(),
      n: 'nonce',
    });

    bind(`https://app.example.com/auth/oauth/google/callback?code=auth-code&state=${encodeURIComponent(state)}`);
    await expect(handleOAuthCallback()).resolves.toEqual({
      error: 'OAuth provider did not return an email address',
    });

    expect(db.tables.users).toHaveLength(0);
    expect(db.tables.oauthAccounts).toHaveLength(0);
    expect(db.tables.sessions).toHaveLength(0);
  });

  it('reuses linked OAuth accounts on subsequent callbacks', async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url === 'https://github.com/login/oauth/access_token') {
        return Response.json({ access_token: crypto.randomUUID() });
      }
      if (url === 'https://api.github.com/user') {
        return Response.json({
          id: 456,
          email: 'linked@example.com',
          login: 'linked',
        });
      }
      return new Response('not found', { status: 404 });
    });
    vi.stubGlobal('fetch', fetchMock);

    const { handleOAuthCallback, signState, db, bind } = await createFixture({
      oauth: {
        providers: {
          github: { clientId: 'github-client', clientSecret: 'github-secret' },
        },
      },
    });

    for (let i = 0; i < 2; i++) {
      const state = await signState('test-secret-with-enough-entropy', {
        provider: 'github',
        redirectTo: '/dashboard',
        ts: Date.now(),
        n: String(i),
      });
      bind(`https://app.example.com/auth/oauth/github/callback?code=code-${i}&state=${encodeURIComponent(state)}`);
      await expect(handleOAuthCallback()).resolves.toMatchObject({ success: true });
    }

    expect(db.tables.users).toHaveLength(1);
    expect(db.tables.oauthAccounts).toHaveLength(1);
    expect(db.tables.sessions).toHaveLength(2);
  });
});

describe('Better Auth-inspired session and verification parity', () => {
  it('returns the current user from a valid session and strips passwordHash', async () => {
    const { signUp, signIn, getCurrentUser, bind } = await createFixture();
    bind();
    await signUp({
      formData: form({
        email: 'current@example.com',
        password: 'password123',
        name: 'Current User',
      }),
    });

    const signInContext = bind('https://app.example.com/auth/signin');
    await signIn({
      formData: form({
        email: 'current@example.com',
        password: 'password123',
      }),
    });

    const cookie = signInContext.locals.auth.sessionCookie;
    bind('https://app.example.com/account', `sid=${cookie}`);
    const user = await getCurrentUser();

    expect(user).toMatchObject({
      email: 'current@example.com',
      name: 'Current User',
      role: 'user',
    });
    expect(user).not.toHaveProperty('passwordHash');
  });

  it('deletes expired sessions during current-user lookup', async () => {
    const { signUp, signIn, getCurrentUser, db, bind } = await createFixture({
      credentials: { sessionDuration: 1 },
    });
    bind();
    await signUp({
      formData: form({
        email: 'expired@example.com',
        password: 'password123',
        name: 'Expired User',
      }),
    });

    const signInContext = bind('https://app.example.com/auth/signin');
    await signIn({
      formData: form({
        email: 'expired@example.com',
        password: 'password123',
      }),
    });

    db.tables.sessions[0].expires = Date.now() - 1;
    bind('https://app.example.com/account', `sid=${signInContext.locals.auth.sessionCookie}`);

    await expect(getCurrentUser()).resolves.toBeNull();
    expect(db.tables.sessions).toHaveLength(0);
  });

  it('signs out by deleting the current session and clearing the cookie', async () => {
    const { signUp, signIn, signOut, db, bind } = await createFixture();
    bind();
    await signUp({
      formData: form({
        email: 'signout@example.com',
        password: 'password123',
        name: 'Sign Out',
      }),
    });

    const signInContext = bind('https://app.example.com/auth/signin');
    await signIn({
      formData: form({
        email: 'signout@example.com',
        password: 'password123',
      }),
    });

    const signOutContext = bind('https://app.example.com/auth/signout', `sid=${signInContext.locals.auth.sessionCookie}`);
    await signOut();

    expect(db.tables.sessions).toHaveLength(0);
    expect(signOutContext.locals.__redirectTo).toBe('/auth/signin');
    expect(signOutContext.locals.__setCookieHeaders[0]).toContain('Max-Age=0');
  });

  it('verifies valid email tokens, deletes them, and sends welcome email', async () => {
    const sentVerificationTokens: string[] = [];
    const sentWelcomeEmail = vi.fn();
    const { signUp, verifyEmail, db, bind } = await createFixture({
      credentials: {
        sendVerificationEmail: async ({ token }: { token: string }) => {
          sentVerificationTokens.push(token);
        },
        sendWelcomeEmail: sentWelcomeEmail,
      },
    });
    bind();

    await signUp({
      formData: form({
        email: 'verify@example.com',
        password: 'password123',
        name: 'Verify User',
      }),
    });

    expect(sentVerificationTokens).toHaveLength(1);
    await expect(verifyEmail(sentVerificationTokens[0])).resolves.toEqual({ success: true });
    expect(db.tables.users[0].emailVerified).toEqual(expect.any(Number));
    expect(db.tables.emailVerifications).toHaveLength(0);
    expect(sentWelcomeEmail).toHaveBeenCalledWith(expect.objectContaining({
      email: 'verify@example.com',
      userId: db.tables.users[0].id,
    }));
  });

  it('rejects expired verification tokens and removes the expired record', async () => {
    const sentVerificationTokens: string[] = [];
    const { signUp, verifyEmail, db, bind } = await createFixture({
      credentials: {
        tokenExpiryMs: 1,
        sendVerificationEmail: async ({ token }: { token: string }) => {
          sentVerificationTokens.push(token);
        },
      },
    });
    bind();

    await signUp({
      formData: form({
        email: 'expired-token@example.com',
        password: 'password123',
        name: 'Expired Token',
      }),
    });

    db.tables.emailVerifications[0].expires = Date.now() - 1;
    await expect(verifyEmail(sentVerificationTokens[0])).resolves.toEqual({
      success: false,
      error: 'This verification link has expired. Please request a new one.',
    });
    expect(db.tables.emailVerifications).toHaveLength(0);
  });

  it('returns a stable error for invalid verification tokens', async () => {
    const { verifyEmail, bind } = await createFixture();
    bind();

    await expect(verifyEmail('not-a-real-token')).resolves.toEqual({
      success: false,
      error: 'Invalid verification link. Please request a new one.',
    });
  });
});

describe('Better Auth-inspired recovery and passwordless parity', () => {
  it('resends verification for existing unverified users and replaces outstanding tokens', async () => {
    const sentTokens: string[] = [];
    const { signUp, resendEmailVerification, db, bind } = await createFixture({
      credentials: {
        sendVerificationEmail: async ({ token }: { token: string }) => {
          sentTokens.push(token);
        },
      },
    });
    bind();

    await signUp({
      formData: form({
        email: 'resend@example.com',
        password: 'password123',
        name: 'Resend User',
      }),
    });
    const firstStoredToken = db.tables.emailVerifications[0].token;

    await resendEmailVerification({
      formData: form({ email: 'RESEND@example.com' }),
    });

    expect(sentTokens).toHaveLength(2);
    expect(db.tables.emailVerifications).toHaveLength(1);
    expect(db.tables.emailVerifications[0].token).not.toBe(firstStoredToken);
  });

  it('does not issue verification resend for already verified users', async () => {
    const { signUp, resendEmailVerification, db, bind } = await createFixture({
      credentials: {
        sendVerificationEmail: async () => {},
      },
    });
    bind();

    await signUp({
      formData: form({
        email: 'already-verified@example.com',
        password: 'password123',
        name: 'Already Verified',
      }),
    });
    db.tables.users[0].emailVerified = Date.now();

    await expect(resendEmailVerification({
      formData: form({ email: 'already-verified@example.com' }),
    })).rejects.toThrow('This email is already verified.');
  });

  it('requests password reset without revealing whether the email exists', async () => {
    const { signUp, requestPasswordReset, db, bind } = await createFixture({
      env: { ORIGIN: 'https://app.example.com' },
    });
    bind();

    await signUp({
      formData: form({
        email: 'reset-me@example.com',
        password: 'password123',
        name: 'Reset Me',
      }),
    });

    const existingContext = bind('https://app.example.com/auth/forgot-password');
    await requestPasswordReset({
      formData: form({ email: 'reset-me@example.com' }),
    });
    expect(db.tables.passwordResets).toHaveLength(1);
    expect(existingContext.locals.__redirectTo).toBe('/auth/forgot-password?sent=1');

    const missingContext = bind('https://app.example.com/auth/forgot-password');
    await requestPasswordReset({
      formData: form({ email: 'missing@example.com' }),
    });
    expect(db.tables.passwordResets).toHaveLength(1);
    expect(missingContext.locals.__redirectTo).toBe('/auth/forgot-password?sent=1');
  });

  it('resets a password with a valid reset token and invalidates sessions', async () => {
    const { signUp, signIn, requestPasswordReset, resetPassword, db, bind, hashToken } = await createFixture();
    bind();
    await signUp({
      formData: form({
        email: 'change-password@example.com',
        password: 'old-password',
        name: 'Change Password',
      }),
    });

    bind('https://app.example.com/auth/signin');
    await signIn({
      formData: form({
        email: 'change-password@example.com',
        password: 'old-password',
      }),
    });
    expect(db.tables.sessions).toHaveLength(1);

    bind('https://app.example.com/auth/forgot-password');
    await requestPasswordReset({
      formData: form({ email: 'change-password@example.com' }),
    });

    db.tables.passwordResets[0].tokenHash = await hashToken('known-reset-token');
    const resetContext = bind('https://app.example.com/auth/reset-password');
    const oldHash = db.tables.users[0].passwordHash;
    await resetPassword({
      formData: form({
        token: 'known-reset-token',
        password: 'new-password',
        confirmPassword: 'new-password',
      }),
    });

    expect(db.tables.passwordResets).toHaveLength(0);
    expect(db.tables.sessions).toHaveLength(0);
    expect(resetContext.locals.__redirectTo).toBe('/auth/login?reset=1');
    expect(db.tables.users[0].passwordHash).not.toBe(oldHash);

    bind('https://app.example.com/auth/signin');
    await signIn({
      formData: form({
        email: 'change-password@example.com',
        password: 'new-password',
      }),
    });
    expect(db.tables.sessions).toHaveLength(1);
  });

  it('rejects expired password reset tokens and deletes them', async () => {
    const { signUp, requestPasswordReset, resetPassword, db, bind, hashToken } = await createFixture();
    bind();
    await signUp({
      formData: form({
        email: 'expired-reset@example.com',
        password: 'password123',
        name: 'Expired Reset',
      }),
    });
    await requestPasswordReset({
      formData: form({ email: 'expired-reset@example.com' }),
    });

    db.tables.passwordResets[0].tokenHash = await hashToken('expired-reset-token');
    db.tables.passwordResets[0].expiresAt = Date.now() - 1;

    await expect(resetPassword({
      formData: form({
        token: 'expired-reset-token',
        password: 'new-password',
        confirmPassword: 'new-password',
      }),
    })).rejects.toThrow('This reset link has expired. Please request a new one.');
    expect(db.tables.passwordResets).toHaveLength(0);
  });

  it('sends and consumes a magic link for an existing user', async () => {
    const sentTokens: string[] = [];
    const { signUp, requestMagicLink, consumeMagicLink, db, bind } = await createFixture({
      magicLinks: {
        sendMagicLinkEmail: async ({ token }: { token: string }) => {
          sentTokens.push(token);
        },
      },
    });
    bind();

    await signUp({
      formData: form({
        email: 'magic@example.com',
        password: 'password123',
        name: 'Magic User',
      }),
    });

    const requestContext = bind('https://app.example.com/auth/magic');
    await requestMagicLink({
      formData: form({ email: 'MAGIC@example.com' }),
    });

    expect(sentTokens).toHaveLength(1);
    expect(db.tables.magicLinks).toHaveLength(1);
    expect(requestContext.locals.__redirectTo).toBe('/auth/verify-email?email=magic%40example.com');

    const consumeContext = bind('https://app.example.com/auth/verify-email');
    await expect(consumeMagicLink(sentTokens[0])).resolves.toEqual({
      success: true,
      email: 'magic@example.com',
    });
    expect(db.tables.sessions).toHaveLength(1);
    expect(db.tables.magicLinks).toHaveLength(0);
    expect(consumeContext.locals.__setCookieHeaders[0]).toContain('sid=');
  });

  it('does not reveal missing users when requesting magic links', async () => {
    const sentEmail = vi.fn();
    const { requestMagicLink, db, bind } = await createFixture({
      magicLinks: {
        sendMagicLinkEmail: sentEmail,
      },
    });
    const context = bind('https://app.example.com/auth/magic');

    await requestMagicLink({
      formData: form({ email: 'missing-magic@example.com' }),
    });

    expect(sentEmail).not.toHaveBeenCalled();
    expect(db.tables.magicLinks).toHaveLength(0);
    expect(context.locals.__redirectTo).toBe('/auth/verify-email?email=missing-magic%40example.com');
  });

  it('rejects expired magic links and deletes them', async () => {
    const sentTokens: string[] = [];
    const { signUp, requestMagicLink, consumeMagicLink, db, bind } = await createFixture({
      magicLinks: {
        tokenExpiryMs: 1,
        sendMagicLinkEmail: async ({ token }: { token: string }) => {
          sentTokens.push(token);
        },
      },
    });
    bind();
    await signUp({
      formData: form({
        email: 'expired-magic@example.com',
        password: 'password123',
        name: 'Expired Magic',
      }),
    });
    await requestMagicLink({
      formData: form({ email: 'expired-magic@example.com' }),
    });
    db.tables.magicLinks[0].expiresAt = Date.now() - 1;

    await expect(consumeMagicLink(sentTokens[0])).resolves.toEqual({
      success: false,
      error: 'This sign-in link has expired. Please request a new one.',
    });
    expect(db.tables.magicLinks).toHaveLength(0);
  });

  it('sends and verifies one-time codes for an existing user', async () => {
    const sentCodes: string[] = [];
    const { signUp, requestOneTimeCode, verifyOneTimeCode, db, bind } = await createFixture({
      oneTime: {
        sendOneTimeCodeEmail: async ({ code }: { code: string }) => {
          sentCodes.push(code);
        },
      },
    });
    bind();
    await signUp({
      formData: form({
        email: 'otp@example.com',
        password: 'password123',
        name: 'OTP User',
      }),
    });

    const requestContext = bind('https://app.example.com/auth/code');
    await requestOneTimeCode({
      formData: form({ email: 'OTP@example.com' }),
    });

    expect(sentCodes).toHaveLength(1);
    expect(sentCodes[0]).toMatch(/^\d{6}$/);
    expect(requestContext.locals.__redirectTo).toBe('/auth/verify-email?email=otp%40example.com&sent=1');

    const verifyContext = bind('https://app.example.com/auth/verify-email');
    await expect(verifyOneTimeCode(sentCodes[0], 'OTP@example.com')).resolves.toEqual({
      success: true,
      email: 'otp@example.com',
    });
    expect(db.tables.sessions).toHaveLength(1);
    expect(db.tables.magicLinks).toHaveLength(0);
    expect(verifyContext.locals.__setCookieHeaders[0]).toContain('sid=');
  });

  it('rejects invalid and expired one-time codes', async () => {
    const sentCodes: string[] = [];
    const { signUp, requestOneTimeCode, verifyOneTimeCode, db, bind } = await createFixture({
      oneTime: {
        tokenExpiryMs: 1,
        sendOneTimeCodeEmail: async ({ code }: { code: string }) => {
          sentCodes.push(code);
        },
      },
    });
    bind();
    await signUp({
      formData: form({
        email: 'bad-otp@example.com',
        password: 'password123',
        name: 'Bad OTP',
      }),
    });
    await requestOneTimeCode({
      formData: form({ email: 'bad-otp@example.com' }),
    });

    await expect(verifyOneTimeCode('000000', 'bad-otp@example.com')).resolves.toEqual({
      success: false,
      error: 'That code is invalid. Check your email and try again.',
      email: 'bad-otp@example.com',
    });

    db.tables.magicLinks[0].expiresAt = Date.now() - 1;
    await expect(verifyOneTimeCode(sentCodes[0], 'bad-otp@example.com')).resolves.toEqual({
      success: false,
      error: 'This sign-in code has expired. Please request a new one.',
      email: 'bad-otp@example.com',
    });
    expect(db.tables.magicLinks).toHaveLength(0);
  });
});

describe('Kuratchi org-mode parity', () => {
  it('signs up an organization, creates the user/session in its Durable Object, and resolves current user', async () => {
    const orgNamespace = new MockOrgNamespace();
    const { signUp, getCurrentUser, db, bind } = await createFixture({
      organizations: { binding: 'ORG_DB' },
      env: { ORG_DB: orgNamespace },
    });
    const signupContext = bind('https://app.example.com/auth/signup');

    await signUp({
      formData: form({
        email: 'Owner@Example.COM',
        password: 'password123',
        name: 'Owner',
        organizationName: 'Acme Inc',
      }),
    });

    expect(db.tables.organizations).toHaveLength(1);
    const doName = db.tables.organizations[0].doName;
    const stub = orgNamespace.stubs.get(doName)!;
    expect(db.tables.organizationUsers).toMatchObject([{
      organizationId: db.tables.organizations[0].id,
      userId: stub.users[0].id,
      email: 'owner@example.com',
    }]);

    expect(stub.users).toMatchObject([{
      email: 'owner@example.com',
      name: 'Owner',
      role: 'user',
    }]);
    expect(stub.sessions).toHaveLength(1);
    expect(signupContext.locals.__setCookieHeaders[0]).toContain('sid=');

    bind('https://app.example.com/account', `sid=${signupContext.locals.auth.sessionCookie}`);
    const user = await getCurrentUser();
    expect(user).toMatchObject({
      email: 'owner@example.com',
      organizationId: db.tables.organizations[0].id,
      organizationName: 'Acme Inc',
      role: 'user',
    });
  });

  it('rejects duplicate org-mode signups by normalized email', async () => {
    const orgNamespace = new MockOrgNamespace();
    const { signUp, bind } = await createFixture({
      organizations: { binding: 'ORG_DB' },
      env: { ORG_DB: orgNamespace },
    });
    bind('https://app.example.com/auth/signup');
    await signUp({
      formData: form({
        email: 'duplicate-org@example.com',
        password: 'password123',
        name: 'First',
        organizationName: 'First Org',
      }),
    });

    await expect(signUp({
      formData: form({
        email: 'DUPLICATE-ORG@example.com',
        password: 'password123',
        name: 'Second',
        organizationName: 'Second Org',
      }),
    })).rejects.toThrow('An account with this email already exists');
  });

  it('verifies org-mode users through the organization Durable Object', async () => {
    const orgNamespace = new MockOrgNamespace();
    const sentTokens: string[] = [];
    const { signUp, verifyEmail, db, bind } = await createFixture({
      credentials: {
        sendVerificationEmail: async ({ token }: { token: string }) => {
          sentTokens.push(token);
        },
      },
      organizations: { binding: 'ORG_DB' },
      env: { ORG_DB: orgNamespace },
    });
    bind('https://app.example.com/auth/signup');

    await signUp({
      formData: form({
        email: 'org-verify@example.com',
        password: 'password123',
        name: 'Verify Org',
        organizationName: 'Verify Org',
      }),
    });

    const doName = db.tables.organizations[0].doName;
    const stub = orgNamespace.stubs.get(doName)!;
    expect(stub.users[0].emailVerified).toBeNull();

    await expect(verifyEmail(sentTokens[0])).resolves.toEqual({ success: true });
    expect(stub.users[0].emailVerified).toEqual(expect.any(Number));
    expect(stub.calls).toContain('markEmailVerified');
  });

  it('stores org-mode password reset tokens in the organization Durable Object', async () => {
    const orgNamespace = new MockOrgNamespace();
    const sentResetLinks: string[] = [];
    const { signUp, signIn, requestPasswordReset, resetPassword, db, bind, hashToken } = await createFixture({
      credentials: {
        sendPasswordResetEmail: async ({ resetUrl }: { resetUrl: string }) => {
          sentResetLinks.push(resetUrl);
        },
        resetPasswordRedirect: '/auth/signin?reset=1',
      },
      organizations: { binding: 'ORG_DB' },
      env: { ORG_DB: orgNamespace },
    });
    bind('https://app.example.com/auth/signup');
    await signUp({
      formData: form({
        email: 'org-reset@example.com',
        password: 'old-password',
        name: 'Org Reset',
        organizationName: 'Reset Org',
      }),
    });

    const doName = db.tables.organizations[0].doName;
    const organizationId = db.tables.organizations[0].id;
    const stub = orgNamespace.stubs.get(doName)!;

    bind('https://app.example.com/auth/signin');
    await signIn({
      formData: form({
        email: 'org-reset@example.com',
        password: 'old-password',
      }),
    });
    expect(stub.sessions).toHaveLength(2);

    bind('https://app.example.com/auth/forgot-password');
    await requestPasswordReset({
      formData: form({ email: 'org-reset@example.com' }),
    });

    expect(db.tables.passwordResets).toHaveLength(0);
    expect(stub.passwordResets).toHaveLength(1);
    expect(stub.calls).toContain('createPasswordReset');
    expect(sentResetLinks).toHaveLength(1);
    expect(sentResetLinks[0]).toContain(`org=${organizationId}`);

    stub.passwordResets[0].tokenHash = await hashToken('known-org-reset-token');
    const oldHash = stub.users[0].passwordHash;
    const resetContext = bind('https://app.example.com/auth/reset-password');
    await resetPassword({
      formData: form({
        org: organizationId,
        token: 'known-org-reset-token',
        password: 'new-password',
        confirmPassword: 'new-password',
      }),
    });

    expect(resetContext.locals.__redirectTo).toBe('/auth/signin?reset=1');
    expect(stub.passwordResets).toHaveLength(0);
    expect(stub.sessions).toHaveLength(0);
    expect(stub.users[0].passwordHash).not.toBe(oldHash);
    expect(stub.calls).toContain('completePasswordReset');

    const signinContext = bind('https://app.example.com/auth/signin');
    await signIn({
      formData: form({
        email: 'org-reset@example.com',
        password: 'new-password',
      }),
    });
    expect(signinContext.locals.__setCookieHeaders[0]).toContain('sid=');
  });

  it('invites and accepts an org member through the organization Durable Object', async () => {
    const orgNamespace = new MockOrgNamespace();
    const sentInvites: string[] = [];
    const { signUp, inviteMember, acceptInvite, signIn, db, bind } = await createFixture({
      credentials: {
        defaultRole: 'member',
        sendInviteEmail: async ({ token }: { token: string }) => {
          sentInvites.push(token);
        },
      },
      organizations: { binding: 'ORG_DB' },
      env: { ORG_DB: orgNamespace },
    });
    const signupContext = bind('https://app.example.com/auth/signup');
    await signUp({
      formData: form({
        email: 'owner-invite@example.com',
        password: 'password123',
        name: 'Invite Owner',
        organizationName: 'Invite Org',
      }),
    });

    bind('https://app.example.com/account/users', `sid=${signupContext.locals.auth.sessionCookie}`);
    await inviteMember({
      email: 'Invited@Example.COM',
      name: 'Invited User',
      role: 'member',
    });

    expect(sentInvites).toHaveLength(1);
    expect(db.tables.organizationUsers).toHaveLength(2);
    expect(db.tables.organizationUsers[1]).toMatchObject({
      organizationId: db.tables.organizations[0].id,
      email: 'invited@example.com',
    });

    const doName = db.tables.organizations[0].doName;
    const stub = orgNamespace.stubs.get(doName)!;
    const invited = stub.users.find((user) => user.email === 'invited@example.com')!;
    expect(invited.passwordHash).toBeNull();

    const acceptContext = bind('https://app.example.com/auth/accept-invite');
    await acceptInvite({
      formData: form({
        token: sentInvites[0],
        password: 'member-password',
        name: 'Accepted Name',
      }),
    });

    expect(acceptContext.locals.__redirectTo).toBe('/dashboard');
    expect(invited.passwordHash).toEqual(expect.any(String));
    expect(invited.emailVerified).toEqual(expect.any(Number));
    expect(invited.name).toBe('Accepted Name');

    const signinContext = bind('https://app.example.com/auth/signin');
    await signIn({
      formData: form({
        email: 'invited@example.com',
        password: 'member-password',
      }),
    });
    expect(signinContext.locals.__setCookieHeaders[0]).toContain('sid=');
  });
});
