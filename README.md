# SuperAgent Skills cloud service (0.2)
Independent API; no user files or secrets in this public repo.
- Auth PostgreSQL: opaque user ID, verified Google subject, plan.
- Skills PostgreSQL: skills, unique SHA-256 objects, versions, user-to-skill install/access relationships. Thirty installations reference one object; no copying.
- Storage: Cloudflare R2, IBM S3 HMAC, Sia trusted HTTPS s3d, Oracle private node, Railway Bucket. All disabled by default; real capacity, pricing and eligibility require verification.
- Config: config.example.json outside repo or SKILLS_CONFIG_JSON. Individual STORAGE_* and GOOGLE_CLIENT_ID server environment variables override JSON. Four multi-account flags default false; additional numbered destinations require legitimate paid accounts and documented provider permission, never free-quota stacking.
- Set AUTH_DATABASE_URL and SKILLS_DATABASE_URL using references to separate Railway PostgreSQL services. Use separate SKILLS_DEV_AUTH_SQLITE / SKILLS_DEV_CATALOG_SQLITE only for local testing.
- For Oracle deploy storage_node:app on VM behind TLS with SKILLS_NODE_TOKEN (random 32+ chars) and persistent SKILLS_NODE_ROOT. For Sia deploy official s3d behind TLS. Do not expose provider credentials to users.
- Set Google OAuth client ID for verified ID tokens. Do not store passwords or tokens. See /health for configuration only, not connectivity.
- Five configurable plan slots; free only enabled. No billing yet.

## API
GET /v1/me, GET /v1/plans, GET /v1/skills?tab=public|installed|my-public|my-private.
POST /v1/skills?name=test&skill_id=optional with raw application/zip body.
POST /v1/skills/{id}/visibility?public=true&confirm=true explicitly makes public; private is default. New versions revert to private for review.
PUT /v1/skills/{id}/installation, DELETE /v1/skills/{id}/installation (never deletes shared file).
PUT /v1/skills/{id}/access/{user_id}?allowed=true&confirm=true owner-only grant/revoke.
GET /v1/skills/{id}/download, owner/public/grantee only, checks SHA-256.
No archive extraction, automatic script execution, or implicit permission changes.
All versions count toward owner quota once per unique hash; installs do not consume additional object capacity.
Pending uploads reserve capacity; administrator reconciliation required for ambiguous outcomes, no automatic retry.
Before public release, implement moderation, rate limiting, backup, account deletion and pending-object reconciliation, and test real OAuth/provider/DB access. Desktop UI integration and official Skill Creator package installation still pending.

python -m unittest -v test_config test_api

### Account volume and connector logos
The account private storage node is a separate destination, ACCOUNT_VOLUME, on http://super-agent-2027.railway.internal:8081. Configure one node token and at most 4 GB; never expose this port publicly. Logo reader accepts only curated connectors/<slug>/logo.png|jpg|jpeg|svg from the exact assets repository, maximum 256 KiB. Configure ASSETS_GITHUB_APP_ID, ASSETS_GITHUB_INSTALLATION_ID, ASSETS_GITHUB_PRIVATE_KEY (PEM), and ASSETS_GITHUB_REPO on the API only. No user token or database credential is forwarded to GitHub. Logos are available through the existing application gate at /v1/assets/connectors/<slug>/<filename>.

### Moderation
One verified Google administrator is allowed by SKILLS.AND.PLUGINS-ADMIN-EMAIL (use SKILLS_ADMIN_EMAIL if Railway rejects hyphens; conflicting values fail closed). New publication requests for Skills and Plugins enter a pending state. Existing unreviewed public listings become pending once, without deleting content. Approval/rejection/blocking requires the exact reviewed version and SHA256, a reason, and explicit confirmation. Block revokes cloud access and installs but does not erase existing offline copies. The separate /mcp/admin Review MCP uses exactly one operator-generated 512-character Bearer key. Configure its SHA-512 digest only in SKILLS-AND-PLUGINS-ADMIN-KEY-SHA512 (fallback SKILLS_ADMIN_KEY_SHA512). No key issuance endpoints or buttons exist. Keep the actual key out of ZIP packages and source. Replace or clear the digest to rotate or disable. Tools preview only submitted content as untrusted text and never execute it or fetch remote plugin servers.

### ChatGPT admin MCP OAuth
Issuer: https://superagent-skills-api.up.railway.app
Protected resource: https://superagent-skills-api.up.railway.app/mcp/admin
OAuth client ID: superagent-admin-chatgpt (public client; token endpoint auth none, S256 PKCE required).
Redirect URI: https://chatgpt.com/connector_platform_oauth_redirect
Scope: review:manage
Authorization URL: /oauth/authorize
Token URL: /oauth/token
Revocation URL: /oauth/revoke
Authorization server discovery: /.well-known/oauth-authorization-server
Protected resource discovery: /.well-known/oauth-protected-resource/mcp/admin
Uses existing account site Google sign-in with explicit allow or deny, the single configured administrator email, short-lived one-use authorization codes, hashed access and rotated refresh tokens, exact resource/redirect validation and revocation. No OpenID Connect ID token, registration endpoint or client secret is needed for this preconfigured OAuth public client. OAuth support is opt-in with ADMIN_OAUTH_ENABLED=true and is disabled by default; the operator-configured admin Review key is separate.
