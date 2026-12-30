# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Self-signed certificates for the synthetic organization and the tests (v20.2): one per key the post-quantum rules tell apart.

Public certificates only (no private key exists for them any more); fictional ``*.synthetic.example`` names; valid to 2036 so no
fixture expires. ``openssl req -x509 -newkey rsa:2048 …`` and ``openssl ecparam -name prime256v1 …`` made them on 2026-12-17.
"""

RSA_2048_PEM = """-----BEGIN CERTIFICATE-----
MIIDKzCCAhOgAwIBAgIURPjUI5DUFSPxugj6wcxtkaYzM0QwDQYJKoZIhvcNAQEL
BQAwJTEjMCEGA1UEAwwacnNhLTIwNDguc3ludGhldGljLmV4YW1wbGUwHhcNMjYx
MjE3MDg0ODA1WhcNMzYxMjE0MDg0ODA1WjAlMSMwIQYDVQQDDBpyc2EtMjA0OC5z
eW50aGV0aWMuZXhhbXBsZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB
AMyNeTVpQjGTKNZmCmgFsRLCn7m071e0bnTawjtmgUKLZXPlL5Aj8XRw99ffpmiF
QrO6qjtI8FKfnVRKTcge9X7fNdM+eZALzeEwsQOnQvQBYxEFa+MdznQPfcUgUpXo
0yOZTVqjHR3dKtPJMJoOWSa5/YZeDeeQzo3+KuuMR7NWo/9dYPtYcOxEoRhcnzxE
130eZN/xoUxFXz6HvZPHTp0IMpg6+cIhMIVBfzFO3gW/krhiIsqSUrTNp8Ki6cOl
wDkKyMvMAtrQ/QN6Mv8Y/cEqvwfyIp6s5gcseHHtU9Rw26U35jVLKTaOYUEzdsPM
RcWnqvwoJPayGZIUjBkQYhsCAwEAAaNTMFEwHQYDVR0OBBYEFADdLvHjno6p9YaT
qJwpGGRE+OqLMB8GA1UdIwQYMBaAFADdLvHjno6p9YaTqJwpGGRE+OqLMA8GA1Ud
EwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAAnXByO0pn6OJ/fltlsmgGdj
G68UUR/vU5x9vRZ/SLQznQ8NHQQ68gWMXeZN7oLicr4A7l4qnPCjSqXFNrBkB/0/
4+U09y30qEpFB9vAipUTfVQWN5Oq4HM9K+k+YglUCJgFbRl2pxmADzDYVPtqLHc9
CVPKgYEQS0rIm1GVbTehSdLaHs5zsbTcyqt3UxnKAGkV0rleylVDmM1Z14+0zpB7
4iPZ1BRCl1dQBluwAzX8rW4q9DsnDWj3wSbrY9TWJQhWck4TmcRBQrPo9YTfvJEZ
VWCj3HIo66xPjQC2i1xk0jXRVZfvswES6dhkz3kQBf5x5cPoAZpVIe+fSz7dJmE=
-----END CERTIFICATE-----
"""

RSA_3072_PEM = """-----BEGIN CERTIFICATE-----
MIIEKzCCApOgAwIBAgIUD6RGY0TyBMlBKZdF/nGWNL4MMrwwDQYJKoZIhvcNAQEL
BQAwJTEjMCEGA1UEAwwacnNhLTMwNzIuc3ludGhldGljLmV4YW1wbGUwHhcNMjYx
MjE3MDg0ODA1WhcNMzYxMjE0MDg0ODA1WjAlMSMwIQYDVQQDDBpyc2EtMzA3Mi5z
eW50aGV0aWMuZXhhbXBsZTCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCCAYoCggGB
AL3gI+5zJ4TnXJsmlpAgr/UegMUqN8POipbUH29+JsN7a66K3U3B+SNmmTMKiZgj
/nxwPxMtEwFZ26LnZPbSMzWB7KBhqVHKNBtPPlvXst4RKF36V3RMwBjZVw+wG/wp
v0usDN799n0e70S1JMdriU7MDIVhhshGWd0fPb31Dfg5TtuAwj9Q8TIUwRs8ejnS
zKP0YQC1lSyshXVE3DED7yCmLSUv0BoFBtXauY/tQbvMpN9gL+pYB6hyewrlnn4B
ANdDpSdHNHj+2gF7GxjLRpdfc3s7p8zcJaPX7Jlge0tD2Ecwv9vwP5qeyzedWQLb
4mF19RRD/HXbzeUtVMsRlHDIO8CmAo+cDl9E54VSvrPatO9nykoM/sFfxj2NMf2U
DPllgSrnPDKMbcRqyV5qXScZGEibxcRQ/FDb+A69J0lf+4pGSVeW5TGfhZCSSxNG
G3wqNrZU1wcOah6D2FvQSCtYdqhr7URqu4OZsRNzbSZxBlLOQnizJZj0YX9AGo+v
9QIDAQABo1MwUTAdBgNVHQ4EFgQUCoqShfZvGo/Pc/48hTVbOYe2l8AwHwYDVR0j
BBgwFoAUCoqShfZvGo/Pc/48hTVbOYe2l8AwDwYDVR0TAQH/BAUwAwEB/zANBgkq
hkiG9w0BAQsFAAOCAYEAJRFxms5gzBsIa5L9NZ9d25ndihZqKoO5x8W25FnUllv0
+b4vQny4B9JFTG6gLtGrmR5w7TWwORQbS3T4YFBypzME/6bzn3wtV1pqb0bZZ6sb
OC6JrUh7Nbr2PHCgBVV78I+ll4Y22PFXxJWfD9Xre32BELaHOzpTh6EIqjc64aRJ
q7Bht4XRHUFrnQ8CEfWDJ+1YOUgnaTON2/KLHmvjzjIXF9IRcbbVY/o5uRwna9CN
UNaad/XNyIZDFo434mF8l4LzPKZ0bnU0Ys8EOYhKZjA50DndHgXHN3jRFdIYDXpC
Aag1fmT/Pu/W+iG7rR5D2AbZYfZtRY2914DOzMxaReTHgdtISMzp95Owpbc3mEiK
oz1iV2KDSzwkwp6eGQc9BPTTcWiT6uQ9inKrv3k084IHkUCiCdayowjPpRg3/nuG
+FMzMYuD8nFCcwKA7P6E6hK74xlFia+dPAiteACb/aIjmr/X8t4Nbz7SmrQHA9zf
ezFpiV983AFX7VM+d4VH
-----END CERTIFICATE-----
"""

P256_PEM = """-----BEGIN CERTIFICATE-----
MIIBmTCCAT+gAwIBAgIUKJKzFu6PN/jady4D3rWuDpCYAYAwCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXcC0yNTYuc3ludGhldGljLmV4YW1wbGUwHhcNMjYxMjE3MDg0
ODA1WhcNMzYxMjE0MDg0ODA1WjAiMSAwHgYDVQQDDBdwLTI1Ni5zeW50aGV0aWMu
ZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABErvKPnKdhmGIJSR/NNj
IDdg1CP8K/ELO8+xj3nZc1/PioSwX7QeqfIBGJYdDZISSgBF2Hen+oqQunMa4tbb
omijUzBRMB0GA1UdDgQWBBRcuyhfTh2a5jhgyQayFCIwWIUKWzAfBgNVHSMEGDAW
gBRcuyhfTh2a5jhgyQayFCIwWIUKWzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMCA0gAMEUCIQDHjEKhFH/od5AXQOYIsTqiadIiqwQkjnJK+e3YjU3cMwIgWWH2
8CTCx5HQWJPaYnvTiZ5V8IcCvmDwUnQdrDPFLY0=
-----END CERTIFICATE-----
"""

P384_PEM = """-----BEGIN CERTIFICATE-----
MIIB1TCCAVygAwIBAgIUJgswkasmWFzZfiqgrdlNLVMEkVcwCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXcC0zODQuc3ludGhldGljLmV4YW1wbGUwHhcNMjYxMjE3MDg0
ODA2WhcNMzYxMjE0MDg0ODA2WjAiMSAwHgYDVQQDDBdwLTM4NC5zeW50aGV0aWMu
ZXhhbXBsZTB2MBAGByqGSM49AgEGBSuBBAAiA2IABLggAvwLC+fQ6+apQ0JyjRRT
rM+szj63/AdafwZpuH7Ft1EPRmNfvyg8fDR8kReZCRC9XX+/yqfC0+ekeBSJTqVB
r1IiAwQIb26KqXsZEQVEYu9EiBb5CJ9c01/8OZ5TkqNTMFEwHQYDVR0OBBYEFMQE
JvsjUIARRQ5HmAgWlqHKC0VQMB8GA1UdIwQYMBaAFMQEJvsjUIARRQ5HmAgWlqHK
C0VQMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDZwAwZAIwZijfCDDITwue
p7IVVNGEItvESEcGwO8ghtG55NdNgM8ScCVxu7E6+C4OM/iFhFKxAjBV5sbfo2T9
3QlGTCvUcA372qjWIZ/a2BdX5BWJtFYUTiz801gmu2RIS6e3cYdaf/o=
-----END CERTIFICATE-----
"""

PEM_BY_KEY = {"rsa2048": RSA_2048_PEM, "rsa3072": RSA_3072_PEM, "p256": P256_PEM, "p384": P384_PEM}


# v20.5: a cluster CA with a chosen remaining life, for GKE Cluster Health (the real CAs expire in 2056 for new clusters, sooner for old ones).
_CA_PEMS = {}


def cluster_ca_pem(days_left):
    """A self-signed P-256 CA certificate (``CN=synthetic-cluster-ca``) that expires ``days_left`` days from now, generated once per value."""
    if days_left not in _CA_PEMS:
        from datetime import datetime, timedelta, timezone

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic-cluster-ca")])
        now = datetime.now(timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=days_left))
                       .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, hashes.SHA256()))
        _CA_PEMS[days_left] = certificate.public_bytes(serialization.Encoding.PEM).decode()
    return _CA_PEMS[days_left]
