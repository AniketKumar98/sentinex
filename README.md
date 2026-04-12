# sentinex
Sentinax: The Agentic AI Maven Plugin for Automated Code Governance. Stop treating AI as a suggestion engine and start using it as a gatekeeper. Sentinax integrates directly into your Maven build lifecycle to perform semantic, security, and architectural code reviews before your code ever leaves your local environment.

The plugin is configured by the consumer project with the target LLM host and model name. It can connect to either:
- an OpenAI-compatible chat completions endpoint
- an Ollama chat endpoint

`sentinax.provider=AUTO` is the default and tries OpenAI-compatible first, then Ollama. You can force a transport with `OPENAI_COMPATIBLE` or `OLLAMA`.

Example severity threshold:
`mvn sentinax:analyze -Dsentinax.severity=HIGH`

Example LLM configuration:
`mvn sentinax:analyze -Dsentinax.baseUrl=http://localhost:1234 -Dsentinax.modelName=qwen2.5-coder`

Example with explicit transport:
`mvn sentinax:analyze -Dsentinax.provider=OPENAI_COMPATIBLE -Dsentinax.baseUrl=https://llm.example.com -Dsentinax.modelName=gpt-4.1-mini -Dsentinax.apiKey=...`

Supported values for `sentinax.severity` are `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL`. The build only fails when a finding is at or above the configured threshold.

When used from a consumer project, the plugin writes `sentinax-report.html` into that project's `target/` directory by default. You can override it with `-Dsentinax.reportDirectory=...`.
