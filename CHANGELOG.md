# Kyzen

## 0.0.3

- Populate missing organization routing fields on the current user from the authenticated tenant session.

## Earlier package transition

### Patch Changes

- Rename the local package identity to `kyzen`.
- Add canonical Kyzen public exports (`initKyzenAuth`, `kyzenAuthMiddleware`, `KyzenAuthConfig`, `kyzenAuthConfig`) while keeping deprecated Kuratchi aliases.
- Move the default cookie name to `kyzen_session` with legacy `kuratchi_session` read, refresh, and signout clearing support.
- Add the `kyzen/koze` adapter subpath while preserving the legacy `kyzen/kuratchi-js` path.

## 0.0.4

### Patch Changes

- Publish the latest framework, ORM, auth, and UI package updates for real app testing.
- Updated dependencies
  - @kuratchi/orm@0.2.3

## 0.0.3

### Patch Changes

- Updated dependencies
  - @kuratchi/orm@0.0.3

## 0.0.2

### Patch Changes

- Updated dependencies
  - @kuratchi/orm@0.0.2
