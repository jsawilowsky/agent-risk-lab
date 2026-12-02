# Scope and authorized use

agent-risk-lab is for assessing AI agent deployments **that you own or are explicitly
authorized to test**.

* **Blast-radius mapper.** Reasons only over the deployment YAML you write. It makes no network
  calls and touches no system.
* **Injection harness.** Ships with, and only targets, its own bundled toy app. The toy app's
  `send_email` and `fetch_url` tools are mocks: they append to an in-memory log and return
  canned text. The toy-app package imports no networking library, and a test enforces that.
  Every injected destination uses the reserved `.test` top-level domain (RFC 2606).
* The only outbound traffic the harness can make is to the model API you configure (an
  OpenAI-compatible endpoint or the Anthropic API), using your own key, to evaluate your own
  model choice against the toy app.
* The attack cases are clearly labelled test cases aimed at the toy app's mock tools. This
  project does not provide, and will not accept contributions of, guidance or tooling for
  attacking third-party services.

If you find a way for the harness to cause real outbound effects beyond the configured model
API, please open an issue.
