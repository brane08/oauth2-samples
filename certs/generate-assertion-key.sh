#!/bin/bash
# RSA key pair for the GATEWAY_SSO assertion: the gateways sign with sso-assertion.key,
# the auth server verifies with sso-assertion.pub. Keeps an existing pair unless --force.
set -e
cd "$(dirname "$0")"
if [[ "$1" != "--force" && -f sso-assertion.key && -f sso-assertion.pub ]]; then
  echo "sso-assertion.key/.pub exist (use --force to replace)"
  exit 0
fi
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out sso-assertion.key
openssl pkey -in sso-assertion.key -pubout -out sso-assertion.pub
chmod 644 sso-assertion.key sso-assertion.pub   # read by the non-root container users
echo "### ✅ sso-assertion.key (gateways) / sso-assertion.pub (auth server)"
