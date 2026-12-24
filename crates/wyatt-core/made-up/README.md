# Made-up private keys

These keys protect nothing. They were made for this folder, and everybody can read them.

An app that starts with a private key in its env file often checks it first. In the sandbox it gets one of these in place of the real one: the same kind, valid, and of no use to anyone.

Made with `openssl genpkey`, as DER. `p-256-sec1.der` is `p-256.der` in the older form that starts with `BEGIN EC PRIVATE KEY`.
