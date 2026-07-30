import { getAuthRuntimeEnv } from '../runtime.js';
import { getAuthDbBinding } from './config.js';

export type RoleDefinitions = Record<string, string[]>;

export interface RolesConfig {
  defaultRole?: string;
}

let _definitions: RoleDefinitions = {};
let _allRoles: string[] = [];
let _defaultRole = 'user';

export function defineRoles<T extends RoleDefinitions>(
  definitions: T,
  config?: RolesConfig,
): { [K in keyof T]: K } {
  _definitions = definitions;
  _allRoles = Object.keys(definitions);
  if (config?.defaultRole) _defaultRole = config.defaultRole;

  const roles = {} as { [K in keyof T]: K };
  for (const key of Object.keys(definitions) as (keyof T & string)[]) {
    (roles as any)[key] = key;
  }
  return roles;
}

export function getRoleDefinitions(): RoleDefinitions {
  return _definitions;
}

export function getAllRoles(): string[] {
  return _allRoles;
}

export function getDefaultRole(): string {
  return _defaultRole;
}

function _matchesPermission(permission: string, pattern: string): boolean {
  if (pattern === permission || pattern === '*') return true;
  if (pattern.endsWith('.*')) {
    const prefix = pattern.slice(0, -2);
    return permission === prefix || permission.startsWith(prefix + '.');
  }
  return false;
}

export function getPermissionsForRole(role: string): string[] {
  const patterns = _definitions[role] || [];
  if (patterns.includes('*')) return _getAllPermissions();
  return _getAllPermissions().filter((permission) =>
    patterns.some((pattern) => _matchesPermission(permission, pattern))
  );
}

export function hasPermission(user: { role?: string } | null, permission: string): boolean {
  if (!user) return false;
  const role = user.role || _defaultRole;
  const patterns = _definitions[role] || [];
  return patterns.some((pattern) => _matchesPermission(permission, pattern));
}

export function hasRole(user: { role?: string } | null, role: string): boolean {
  if (!user) return false;
  return (user.role || _defaultRole) === role;
}

function _getDb(): any {
  const bindingName = getAuthDbBinding();
  const binding = getAuthRuntimeEnv()[bindingName];
  if (!binding) throw new Error(`[kuratchi/auth] No ${bindingName} binding found.`);
  return binding;
}

type ActionInput = { formData: FormData };

export async function assignRole({ formData }: ActionInput): Promise<void> {
  const { getCurrentUser } = await import('./credentials.js');
  const currentUser = await getCurrentUser();
  if (!currentUser || !hasPermission(currentUser, 'users.update')) {
    throw new Error('Not authorized to assign roles');
  }

  const userId = formData.get('userId') as string;
  const role = formData.get('role') as string;

  if (!userId || !role) throw new Error('User ID and role are required');
  if (!_allRoles.includes(role)) throw new Error(`Invalid role: ${role}`);

  const db = _getDb();
  await db.prepare('UPDATE users SET role = ? WHERE id = ?').bind(role, userId).run();
}

export async function getRolesData() {
  const { getCurrentUser } = await import('./credentials.js');
  const currentUser = await getCurrentUser();
  if (!currentUser) {
    return {
      isAuthenticated: false,
      user: null,
      roles: [],
      userRole: null,
      permissions: [],
      roleDefinitions: {},
      allPermissions: [],
      allUsers: [],
    };
  }

  const userRole = currentUser.role || _defaultRole;
  const permissions = getPermissionsForRole(userRole);

  let allUsers: any[] = [];
  if (hasPermission(currentUser, 'users.read')) {
    const db = _getDb();
    const result = await db.prepare('SELECT id, email, name, role, createdAt FROM users').all();
    allUsers = (result?.results ?? []).map((user: any) => ({
      ...user,
      role: user.role || _defaultRole,
    }));
  }

  return {
    isAuthenticated: true,
    user: currentUser,
    userRole,
    roles: _allRoles,
    roleDefinitions: _definitions,
    permissions,
    allPermissions: _getAllPermissions(),
    allUsers,
  };
}

function _getAllPermissions(): string[] {
  const permissions = new Set<string>();
  for (const patterns of Object.values(_definitions)) {
    for (const pattern of patterns) {
      if (pattern !== '*' && !pattern.endsWith('.*')) {
        permissions.add(pattern);
      }
    }
  }
  return Array.from(permissions);
}
