# Passive WAF classification

## Scope

ARTEX classifies responses that have already passed through its recording proxy. The classifier uses the response status, headers, cookies and a bounded prefix of the body. It performs no extra requests and does not alter the request or response.

The first policy version recognizes interception or challenge responses associated with:

- Cloudflare
- AWS WAF
- Akamai
- Imperva
- ModSecurity / CRS
- SafeLine (雷池)
- Alibaba Cloud WAF

Each positive result contains a stable vendor ID and display name, confidence, interception type (`block`, `challenge` or `rate_limit`), fixed evidence signals and a policy version. Dynamic header values and response text are not copied into the evidence.

## Decision boundary

Only these response statuses enter classification: `403`, `405`, `406`, `429`, `451` and `503`. A blocking status alone is never enough. The response must also contain a recognized interception header, challenge marker or vendor-specific block-page signature. Vendor identity headers can corroborate a signature but cannot classify a response on their own. Generic hosting headers, such as CloudFront's `x-amz-cf-id` and API Gateway's `x-amzn-requestid`, count only as corroboration for AWS WAF; a WAF action header or a specific block-page signature is still required. A bare ModSecurity product name also needs the `x-mod-security` identity header, while the product's standard rejection text remains sufficient on its own.

This conservative boundary intentionally does not classify:

- an ordinary `200` page served behind a CDN;
- a generic application `403` that happens to pass through a CDN;
- a documentation page that merely discusses WAF products;
- responses whose fingerprints were removed or rewritten beyond the known profiles.

The confidence value is a weighted fingerprint score, not a guarantee that a particular WAF product is deployed. Response headers and bodies are controlled by the target side and can be spoofed, stripped or rewritten. A missing classification means “not recognized from this response”, not “no protection exists”.

## Storage and display

The recording proxy evaluates the response while writing its traffic index. Positive results are stored in `exchange_waf` keyed by the captured exchange ID. Traffic listings expose the structured result through the existing traffic API and `traffic_search`; the Traffic page shows a vendor badge and the exchange detail panel lists confidence, interception type and evidence. Deleting captured traffic also deletes its WAF assessment.

Older traffic databases need no destructive migration: opening the index creates the sidecar table when it is absent.

## Out of scope

This phase does not generate bypass payloads, mutate requests, switch content types, repeat blocked requests, rotate transports, or conceal client fingerprints. Those activities require a separate bounded probe design with explicit authorization, request budgets, stop conditions and application-level verification. Passive classification alone must not be treated as proof that an endpoint is vulnerable or reachable.

## Validation

Policy tests cover all seven vendor families, challenge/block/rate-limit mappings, ordinary CDN traffic, generic application `403` responses and documentation pages. Traffic tests record a synthetic Cloudflare challenge response, verify persistence through the page API and `traffic_search` path, then verify that an ordinary `403` remains unclassified and deleting the host removes the sidecar row. Server tests verify the frontend DTO preserves the assessment.

These tests use synthetic responses. They validate rule behavior and storage integration; they are not an end-to-end test against live managed WAF deployments.
