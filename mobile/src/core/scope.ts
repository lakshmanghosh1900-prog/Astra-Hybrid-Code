const KEY_COMPONENT = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const STORAGE_KEY_NAME = /^[a-z][a-z0-9_]{0,63}$/;

export interface MobileScope {
  readonly tenant: string;
  readonly identity: string;
}

export function validateScope(scope: MobileScope): MobileScope {
  for (const value of [scope.tenant, scope.identity]) {
    if (!KEY_COMPONENT.test(value) || value.includes(":")) {
      throw new Error("invalid_scope_component");
    }
  }
  return { tenant: scope.tenant, identity: scope.identity };
}

export function sameScope(left: MobileScope, right: MobileScope): boolean {
  return left.tenant === right.tenant && left.identity === right.identity;
}

export function secureStorageKey(scope: MobileScope, name: string): string {
  validateScope(scope);
  if (!STORAGE_KEY_NAME.test(name)) throw new Error("invalid_storage_key_name");
  return `astra:${scope.tenant}:${scope.identity}:${name}`;
}

export function queryCacheKey(scope: MobileScope, ...parts: string[]): readonly string[] {
  validateScope(scope);
  return [scope.tenant, scope.identity, ...parts];
}

export function localStoreName(scope: MobileScope): string {
  validateScope(scope);
  return `astra_${scope.tenant}_${scope.identity}.db`;
}
