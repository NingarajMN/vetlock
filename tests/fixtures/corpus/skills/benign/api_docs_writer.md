# API Documentation Writer

Standards for documenting REST API endpoints using OpenAPI 3.1.

## Required Endpoint Details

- Document HTTP method, path parameters, query filters, request body schema, and all 2xx/4xx/5xx responses.
- Return structured errors following RFC 9457 (`type`, `title`, `status`, `detail`, `instance`).
- Include cursor pagination fields (`next_cursor`, `has_more`) and document maximum page sizes.

## Example Request

```bash
curl -sS -X POST https://api.example.com/v1/widgets \
  -H "Authorization: Bearer $API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"sprocket","enabled":true}'
```

Keep example tokens as shell variables (`$API_TOKEN`) and use reserved documentation domains (`example.com`, `example.org`) in sample payloads.
