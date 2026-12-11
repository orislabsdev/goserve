feat(config): add configurable API path and API-only mode

Introduce API_PATH and API_ONLY options o decouple the backend proxy 
prefix from hardcoded "/api/" and to allow running GoServe as a pure 
API gateway without static file serving.

- config: add APIPath (env API_PATH, default "/api/") and APIOnly
  (env API_ONLY, default false) to Config
- server: register the API handler at cfg.APIPath instead of the
  hardcoded "/api/" and log the proxy target on startup
- server: skip the static handler when APIOnly is set and serve 404
  for all non-API routes via a catch-all
- server: pass apiPath to serveStatic and reject requests matching the
  API prefix so they no longer fall through to index.html
- server: make productionSecurityHeadersMiddleware config-aware so
  security headers are applied based on cfg.APIPath rather than a
  hardcoded prefix
- docs: add API_PATH and API_ONLY to config.example.json and
  server.env.example
- docs: translate CHANGELOG.md to English and document the new options
- chore: remove stray "™" from the Makefile help target and add a
  trailing newline