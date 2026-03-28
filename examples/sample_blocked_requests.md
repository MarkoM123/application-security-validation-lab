# Sample Blocked Requests

These are representative blocked outcomes from the replay dataset.

## Examples

- `susp-001` `GET /../../etc/passwd`
  - Trigger: `PATH-002` (traversal-like path)
  - Action: `BLOCK`

- `susp-002` `GET /admin`
  - Trigger: `PATH-001` (admin path probing)
  - Action: `BLOCK`

- `susp-003` `POST /login`
  - Triggers: `HDR-001`, `REQ-003`, `HDR-002`
  - Action: `BLOCK`

- `api-003` `POST /api/orders`
  - Trigger: `API-002` (unsafe method usage)
  - Action: `BLOCK`

- `edge-002` `GET /.git/config`
  - Trigger: `PATH-003` (hidden route probing)
  - Action: `BLOCK`
