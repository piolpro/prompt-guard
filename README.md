# prompt-guard

Static defensive scanner for prompt-injection, secret exposure and unsafe tool instructions in AI agent configurations.

![CI](https://github.com/piolpro/prompt-guard/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

`prompt-guard` scans prompts, skills, agent rules, MCP configuration and markdown instructions for high-risk patterns before they reach an agent. It is a defensive pre-commit/CI tool, not a substitute for runtime sandboxing.

## Features

- Prompt-injection and instruction-override pattern detection
- Secret-like token and private-key detection
- Unsafe tool-use instructions such as unrestricted shell or exfiltration
- JSON, text and SARIF-style finding output
- Zero dependencies and pre-commit friendly

## Install

```bash
pip install .
```

For development, clone the repository and run it directly:

```bash
python -m pip install -e .
```

## Quick start

```bash
prompt-guard scan . --fail-on high
prompt-guard scan prompts/ --json findings.json
```

## Test

```bash
python -m unittest discover -s tests -v
```

The core library uses only the Python standard library unless explicitly documented otherwise.

## License

MIT. See [LICENSE](LICENSE).
