# ffgcvs-blue-kit-team

A Claude plugin for defenders: vulnerability triage and verification, malware analysis and reverse
engineering, and detection engineering for Microsoft Sentinel / Defender XDR, Splunk, Google SecOps
and Elastic, plus YARA. It is built for systems you own, maintain or are authorised to defend.

This repository is also a plugin marketplace (`ffgcvs-plugins`), so you can install straight from it.

> Community plugin. Not affiliated with or endorsed by Anthropic.

## Install

**Claude Code**

```bash
claude plugin marketplace add ffgcvs/ffgcvs-blue-kit-team
claude plugin install ffgcvs-blue-kit-team@ffgcvs-plugins
```

**Claude app (web or desktop)**: open Plugins, choose **Add > Add marketplace**, enter
`ffgcvs/ffgcvs-blue-kit-team`, then add **ffgcvs-blue-kit-team**.

## Documentation

Full documentation, including responsible-use rules and everything the plugin runs, sends and
fetches, is in [plugins/ffgcvs-blue-kit-team/README.md](plugins/ffgcvs-blue-kit-team/README.md).

## Repository layout

```
.claude-plugin/marketplace.json    marketplace catalogue
plugins/ffgcvs-blue-kit-team/      the plugin
tools/                             optional companion scripts (not part of the plugin)
```

## License

MIT. See [LICENSE](LICENSE).
