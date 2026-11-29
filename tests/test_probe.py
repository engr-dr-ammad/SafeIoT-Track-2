"""Prober parser/semantics tests for OpenSSL 3.0 and 3.5 client output (development tests)."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from cryptoclaim import probe

A30 = '40F7:error:0A000410:SSL routines:ssl3_read_bytes:sslv3 alert handshake failure:../ssl/record/rec_layer_s3.c:1599:SSL alert number 40'
A35 = '40F7:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../ssl/record/rec_layer_s3.c:1605:SSL alert number 40'
APV = '40F7:error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:../ssl/record/rec_layer_s3.c:1599:SSL alert number 70'
LOCAL = '40F7:error:0A0000BF:SSL routines:tls_setup_handshake:no protocols available:../ssl/statem/statem_lib.c:104:'

def test_peer_alert_formats_30_and_35():
    for s, n in ((A30, 40), (A35, 40), (APV, 70)):
        m = probe.PEER_ALERT.search(s); assert m and int(m.group(2)) == n
def test_local_error_is_not_a_peer_alert():
    assert probe.PEER_ALERT.search(LOCAL) is None
def test_group_parsing_both_formats():
    assert probe._group_of({'Server Temp Key': 'X25519, 253 bits'}) == 'x25519'
    assert probe._group_of({'Server Temp Key': 'ECDH, prime256v1, 256 bits'}) == 'secp256r1'
    assert probe._group_of({'Server Temp Key': 'DH, 3072 bits'}) == 'ffdhe3072'
    assert probe._group_of({'Negotiated TLS1.3 group': 'X25519'}) == 'x25519'
    assert probe._group_of({}) is None                       # static RSA: no group demonstrated
def test_sigalg_parsing_both_formats():
    assert probe._sigalg_of({'Signature type': 'RSA-PSS', 'Hash used': 'SHA256'}) == 'rsa_pss_rsae_sha256'
    assert probe._sigalg_of({'Signature type': 'RSA', 'Hash used': 'SHA384'}) == 'rsa_pkcs1_sha384'
    assert probe._sigalg_of({'Signature type': 'rsa_pss_rsae_sha256'}) == 'rsa_pss_rsae_sha256'
    assert probe._sigalg_of({'Peer signature type': 'ecdsa_secp256r1_sha256'}) == 'ecdsa_secp256r1_sha256'
def test_verify_requires_negotiated_value():
    assert probe._verify('enabled', {'Ciphersuite': 'AES128-GCM-SHA256'}, {}, 'group', 'x25519')[0] == 'inconclusive'
    assert probe._verify('enabled', {'Server Temp Key': 'X448, 448 bits'}, {}, 'group', 'x25519')[0] == 'inconclusive'
    assert probe._verify('enabled', {'Server Temp Key': 'X25519, 253 bits'}, {}, 'group', 'x25519')[0] == 'enabled'
def test_combine_semantics():
    c = probe._combine
    assert c([('a', 'enabled', {}), ('b', 'rejected_with_controls', {})]) == 'enabled'
    assert c([('a', 'rejected_with_controls', {}), ('b', 'not-applicable', {})]) == 'rejected'
    assert c([('a', 'rejected_with_controls', {}), ('b', 'conditionally_rejected', {})]) == 'conditional'
    assert c([('a', 'incompatible', {})]) == 'incompatible'
    assert c([('a', 'not-applicable', {})]) == 'not-applicable'
def test_prerequisites():
    assert probe._sig_compatible('ecdsa_secp256r1_sha256', 'RSA') is False and probe._sig_compatible('rsa_pss_rsae_sha256', 'RSA') is True
    assert probe._suite_auth('TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256') == 'EC' and probe._suite_auth('TLS_RSA_PSK_WITH_AES_128_GCM_SHA256') is None
