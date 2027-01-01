# Synthetic SBOMs

English | [繁體中文](README.zh-TW.md)

The acceptance tests use these two CycloneDX files. Their content is fictional, so you can use them to try importing and matching.

| File | Format | Content |
| --- | --- | --- |
| [payment-1.4.cdx.json](payment-1.4.cdx.json) | 1.6 | The old version of a payment service. It pulls in `org.example/ledger` 1.4 through two paths |
| [payment-1.5.cdx.json](payment-1.5.cdx.json) | 1.7 | The new version of the payment service, with `org.example/ledger` upgraded to 1.5 |

Both contain all five component types, an npm package with the same name and a package without a version.
