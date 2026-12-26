# SuperAgent Skills cloud service

Early implementation, source code only. No user files or secrets belong in this public repository.
The local SuperAgent desktop client and real provider accounts are not connected yet.

## Storage
Five optional backends: Cloudflare R2, IBM COS (S3 HMAC), Sia (trusted HTTPS s3d gateway), Oracle (private storage node running on the VM), and Railway Bucket (S3). All are disabled by default.
Provider limits in config.example.json are conservative planning values; Oracle 150 GB data disk plus its 50 GB boot volume. Actual free entitlement, sign-up, availability, recurring limits and costs must be verified before enabling. Railway Bucket is billed by usage. No promised free capacity.
Set numbered fields such as STORAGE_CLOUDFLARE_ENABLED_0. Four STORAGE_ALLOW_MULTIPLE_ACCOUNTS_* flags default false. Additional numbered destinations require explicit flag, legitimate paid accounts and documented provider authorization; this must not be used to circumvent free quotas. Allocation uses configured capacity, not automatic failover on ambiguous writes. No paid plan is enabled without further setup.
Do not recycle existing provider IDs with a different endpoint/bucket; stored records refer to them.

## Deploy
1. Create a separate PostgreSQL database and set DATABASE_URL securely in Railway. Do not copy secrets into Git.
2. Copy config.example.json into a private config.json or set SKILLS_CONFIG_JSON in the server's environment (never in a frontend or public repository). Set Google OAuth client ID, and the credentials for each authorized bucket/gateway. For Sia deploy the official s3d gateway behind authenticated HTTPS. For Oracle optionally deploy storage_node:app on the VM with a private disk, TLS and SKILLS_NODE_TOKEN (32+ random characters); SKILLS_NODE_ROOT must be a persistent path.
3. Build the Dockerfile (PORT is supplied by Railway). For dev only, set SKILLS_DEV_SQLITE to a local temporary database and run uvicorn app:app.
4. GET /health shows configuration availability only, not connectivity. Test provider PUT/GET and auth using harmless test packages before real uploads.

## API
Google ID token Bearer auth (verified server-side with configured audience; subject is the owner identity). POST /v1/skills (name query parameter, optional skill_id query parameter, raw application/zip body) saves a new private ZIP version. POST /v1/skills/{id}/visibility?public=true&confirm=true explicitly publishes; false makes private. GET /v1/skills?tab=public|my-public|my-private lists authorized packages; GET /v1/skills/{id}/download verifies digest. Installed remains local to desktop until sync is built. GET /v1/plans returns enabled plan caps; five configurable slots with free only enabled; payment and user plan management intentionally not implemented.
No script execution, archive extraction, automatic external instructions, or credentials in downloaded skills. Publish only after local review; add moderation, abuse/rate limits, backups, audit, pagination, pending-upload reconciliation, and integration tests before public production use.
User quota counts all versions. Pending uploads reserve capacity; administrator reconciliation is required after uncertain failure. No silent auto replay.
 
## Tests
python -m unittest -v test_config
