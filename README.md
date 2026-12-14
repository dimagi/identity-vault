# identity-vault

An extension project for [connect-id](https://github.com/dimagi/connect-id), the PersonalID
server.

The identity vault is the isolated service behind PersonalID Identity Services. It stores
biometric templates and does the matching: it enrols a person's template and checks later
captures against it. The vault runs in its own cloud accounts, separate from PersonalID. It has
no inbound endpoint. It pulls sealed actions from PersonalID's queue and sends results back the
same way, so raw biometric data never passes through PersonalID in readable form.

The first use is a proof of concept for asynchronous palm biometrics.

## Related repos

- [connect-id](https://github.com/dimagi/connect-id): the PersonalID server, which relays actions
  to the vault and stores their results.
- [identity-protocols](https://github.com/dimagi/identity-protocols): the shared message formats
  and test vectors.
- [identity-extension-app](https://github.com/dimagi/identity-extension-app): the Android app that
  captures biometrics and seals them for the vault.

## Status

Early development. Nothing here is ready for use yet.
