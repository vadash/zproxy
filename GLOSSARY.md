# zproxy

LAN gateway that shares paid coding-plan subscriptions with trusted clients. It holds the provider credentials; clients authenticate to the proxy.

## Language

**Client key**:
The single secret a client presents to zproxy to use any provider.
_Avoid_: API key, proxy key

**Provider key**:
The upstream subscription credential zproxy holds for a provider. Clients never see it.
_Avoid_: API key, upstream key
