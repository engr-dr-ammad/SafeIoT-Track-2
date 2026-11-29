"""Engine and CBOM-parser regression tests (development tests, incl. the v0.4 review counterexamples)."""
import sys, pathlib, pytest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from cryptoclaim import engine, cbom

INV = {'app_present': ['alg:SHA-512'], 'lib': {'suite': ['suite:TLS_X_OK', 'suite:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384'], 'alg': ['alg:AES-256-CBC', 'alg:SHA-512']},
       'lib_complete': {'suite': True, 'alg': True}, 'universe': {'suite': ['suite:TLS_X_OK', 'suite:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384', 'suite:TLS_KNOWN_BUT_ABSENT']}}
CBC = 'suite:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384'
def beh(a, purpose='tls12-record'): return {a: {'executed': True, 'purposes': {purpose}, 'callers': {'libssl.so.3'}, 'completed': 1, 'attrs': {}, 'observations': set()}}
def V(rep, a): return next(r for r in rep['assets'] if r['asset'] == a)

# --- the six counterexamples from the v0.4 review, with the corrected expectation ---
def test_r1_product_asset_found_statically_is_supported():
    assert V(engine.reconcile({'alg:SHA-512'}, INV, {}, {}, 'product'), 'alg:SHA-512')['verdict'] == 'SUPPORTED'
def test_r2_product_suite_disabled_in_deployment_is_supported_in_product_scope():
    assert V(engine.reconcile({'suite:TLS_X_OK'}, INV, {'suite:TLS_X_OK': 'rejected'}, {}, 'product'), 'suite:TLS_X_OK')['verdict'] == 'SUPPORTED'
def test_r3_kdf_attribute_without_observation_is_unverified_not_supported():
    r = V(engine.reconcile({'kdf:PBKDF2-HMAC-SHA512'}, INV, {'kdf:PBKDF2-HMAC-SHA512': 'enabled'}, {}, 'deployment', {'kdf:PBKDF2-HMAC-SHA512': {'iterations': '5000'}}), 'kdf:PBKDF2-HMAC-SHA512')
    assert r['verdict'] == 'SUPPORTED' and r['attributes']['iterations']['status'] == 'unverified'
def test_r4_runtime_positive_and_deployment_negative_is_conflicting():
    assert V(engine.reconcile({CBC}, INV, {CBC: 'rejected'}, beh(CBC), 'deployment'), CBC)['verdict'] == 'CONFLICTING'
def test_r5_algorithm_implied_by_rejected_suite_is_undeclared():
    assert V(engine.reconcile({CBC}, INV, {CBC: 'rejected'}, beh('alg:AES-256-CBC'), 'deployment'), 'alg:AES-256-CBC')['verdict'] == 'UNDECLARED'
def test_r6_unknown_suite_with_incomplete_capability_list_is_unverified():
    inv = {**INV, 'lib_complete': {'alg': True}}
    assert V(engine.reconcile({'suite:TLS_UNKNOWN'}, inv, {}, {}, 'deployment'), 'suite:TLS_UNKNOWN')['verdict'] == 'UNVERIFIED'

# --- further rules ---
def test_unrecognised_suite_name_with_complete_list_is_unverified():
    assert V(engine.reconcile({'suite:TLS_FOO_BAR'}, INV, {}, {}, 'deployment'), 'suite:TLS_FOO_BAR')['verdict'] == 'UNVERIFIED'
def test_known_suite_absent_from_complete_library_is_contradicted():
    r = V(engine.reconcile({'suite:TLS_KNOWN_BUT_ABSENT'}, INV, {}, {}, 'deployment'), 'suite:TLS_KNOWN_BUT_ABSENT')
    assert r['verdict'] == 'CONTRADICTED' and 'not implemented by the loaded library' in r['reasons']
def test_algorithm_implied_by_enabled_declared_suite_is_explained():
    assert V(engine.reconcile({CBC}, INV, {CBC: 'enabled'}, beh('alg:AES-256-CBC'), 'deployment'), 'alg:AES-256-CBC')['verdict'] == 'EXPLAINED'
def test_unknown_purpose_is_never_explained():
    r = V(engine.reconcile({CBC}, INV, {CBC: 'enabled'}, beh('alg:AES-256-CBC', 'unknown'), 'deployment'), 'alg:AES-256-CBC')
    assert r['verdict'] == 'UNATTRIBUTED' and r['verdict'] != 'EXPLAINED'
def test_unknown_purpose_without_implying_claim_is_undeclared():
    r = V(engine.reconcile(set(), INV, {}, beh('alg:AES-256-CBC', 'unknown'), 'deployment'), 'alg:AES-256-CBC')
    assert r['verdict'] == 'UNDECLARED' and any('purpose unknown' in x for x in r['reasons'])
def test_tls13_record_purpose_not_explained_by_tls12_suite():
    assert V(engine.reconcile({CBC}, INV, {CBC: 'enabled'}, beh('alg:AES-256-CBC', 'tls13-record'), 'deployment'), 'alg:AES-256-CBC')['verdict'] == 'UNDECLARED'

# --- v0.5 review counterexamples (round 2) ---
def test_r7_incomplete_inventory_flag_false_gives_unknown():
    assert engine._presence_lib('alg:AES-128-GCM', {'lib_complete': {'alg': False}, 'lib': {'alg': []}}) == 'unknown'
    assert engine._presence_lib('alg:AES-128-GCM', {'lib_complete': {'alg': False}, 'lib': {'alg': ['alg:AES-128-GCM']}}) == 'present'
def test_r8_plugin_crypto_has_unknown_purpose():
    b = engine.behaviour_assets({'contexts': {'enc:AES-256-GCM@plugin.so#none': {'contexts': 1, 'done': 1}}}, 'mosquitto')
    assert b['alg:AES-256-GCM']['purposes'] == {'unknown'}
def test_r9_single_libssl_cbc_without_signature_is_unknown_and_undeclared():
    b = engine.behaviour_assets({'contexts': {'enc:AES-256-CBC@libssl.so.3#none': {'contexts': 1, 'done': 1}}}, 'mosquitto')
    assert b['alg:AES-256-CBC']['purposes'] == {'unknown'}
    assert V(engine.reconcile({CBC}, INV, {CBC: 'enabled'}, b, 'deployment'), 'alg:AES-256-CBC')['verdict'] == 'UNATTRIBUTED'
def test_r10_api_signatures_map_to_record_purposes():
    b = engine.behaviour_assets({'contexts': {'enc:AES-256-GCM@libssl.so.3#tls13-seq-nonce': {'contexts': 1, 'done': 5},
                                              'enc:AES-128-GCM@libssl.so.3#tls12-record': {'contexts': 1, 'done': 0}}}, 'mosquitto')
    assert b['alg:AES-256-GCM']['purposes'] == {'tls13-record'} and b['alg:AES-128-GCM']['purposes'] == {'tls12-record'}
def test_r11_cross_context_reuse_is_observation_not_purpose():
    b = engine.behaviour_assets({'contexts': {'enc:AES-256-CBC@libssl.so.3#none': {'contexts': 2, 'done': 2}}, 'cross_context_key_reuse': ['enc:AES-256-CBC@libssl.so.3']}, 'mosquitto')
    assert b['alg:AES-256-CBC']['purposes'] == {'unknown'} and b['alg:AES-256-CBC']['observations']
def test_missing_scope_with_scope_dependent_verdict_is_unverified():
    r = V(engine.reconcile({'suite:TLS_X_OK'}, INV, {'suite:TLS_X_OK': 'rejected'}, {}, None), 'suite:TLS_X_OK')
    assert r['verdict'] == 'UNVERIFIED' and 'CBOM scope missing or unknown' in r['reasons']
def test_ambiguous_identity_never_supported():
    assert V(engine.reconcile({'suite:TLS_X_OK'}, INV, {'suite:TLS_X_OK': 'enabled'}, {}, 'deployment', ambiguous={'suite:TLS_X_OK'}), 'suite:TLS_X_OK')['verdict'] == 'UNVERIFIED'
def test_attribute_mismatch_and_conflict():
    b = {'kdf:PBKDF2-HMAC-SHA512': {'executed': True, 'purposes': {'application'}, 'callers': {'m'}, 'completed': 1, 'attrs': {'iterations': '101'}}}
    r = V(engine.reconcile({'kdf:PBKDF2-HMAC-SHA512'}, INV, {'kdf:PBKDF2-HMAC-SHA512': 'enabled'}, b, 'deployment', {'kdf:PBKDF2-HMAC-SHA512': {'iterations': '10000'}}), 'kdf:PBKDF2-HMAC-SHA512')
    assert r['attributes']['iterations']['status'] == 'mismatch'
    r = V(engine.reconcile({'kdf:PBKDF2-HMAC-SHA512'}, INV, {'kdf:PBKDF2-HMAC-SHA512': 'enabled'}, b, 'deployment', {'kdf:PBKDF2-HMAC-SHA512': {'iterations': '101'}}, {'kdf:PBKDF2-HMAC-SHA512': {'iterations': '5000'}}), 'kdf:PBKDF2-HMAC-SHA512')
    assert r['attributes']['iterations']['status'] == 'conflicting'
def test_served_certificate_excludes_other_declared_value():
    assert V(engine.reconcile({'certkey:RSA-4096'}, INV, {'certkey:RSA-2048': 'enabled'}, {}, 'deployment'), 'certkey:RSA-4096')['verdict'] == 'CONTRADICTED'
def test_library_capability_alone_is_not_an_undeclared_product_asset():
    assert V(engine.reconcile(set(), INV, {}, {}, 'product'), 'alg:SHA-512')['verdict'] == 'UNDECLARED'  # app references it
    assert all(r['verdict'] != 'UNDECLARED' for r in engine.reconcile(set(), {**INV, 'app_present': []}, {}, {}, 'product')['assets'])

# --- negative-control CBOMs (malformed / ambiguous / unsupported claims) ---
def base(): return cbom.build({'proto:tls1.2', 'suite:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 'alg:AES-256-GCM'}, 'deployment')
def test_nc_malformed_spec_version_rejected():
    d = base(); d['specVersion'] = '1.5'
    with pytest.raises(ValueError): cbom.parse(d)
def test_nc_missing_scope_reported():
    p = cbom.parse(cbom.build({'proto:tls1.2'}, None)); assert p['scope'] is None and 'scope missing or unknown' in p['problems']
def test_nc_tls13_suite_under_tls12_is_ambiguous():
    d = base(); d['components'][0]['cryptoProperties']['protocolProperties']['cipherSuites'].append({'name': 'TLS_AES_128_GCM_SHA256'})
    assert 'suite:TLS_AES_128_GCM_SHA256' in cbom.parse(d)['ambiguous']
def test_nc_mode_conflict_is_ambiguous():
    d = base(); c = next(x for x in d['components'] if x['name'] == 'AES-256-GCM'); c['cryptoProperties']['algorithmProperties']['mode'] = 'cbc'
    assert 'alg:AES-256-GCM' in cbom.parse(d)['ambiguous']
def test_nc_oid_mismatch_is_ambiguous():
    d = base(); c = next(x for x in d['components'] if x['name'] == 'AES-256-GCM'); c['cryptoProperties']['oid'] = '2.16.840.1.101.3.4.1.2'
    assert 'alg:AES-256-GCM' in cbom.parse(d)['ambiguous']
def test_nc_unrecognised_algorithm_name_is_ambiguous():
    d = cbom.build({'alg:AES256GCM'}, 'deployment'); assert 'alg:AES256GCM' in cbom.parse(d)['ambiguous']
def test_nc_unsupported_asset_type_becomes_unverified_claim():
    d = base(); d['components'].append({'type': 'cryptographic-asset', 'bom-ref': 'c1', 'name': 'device cert', 'cryptoProperties': {'assetType': 'certificate'}})
    p = cbom.parse(d); assert p['unsupported']
    rep = engine.reconcile(p['assets'], INV, {}, {}, p['scope'], unsupported=p['unsupported'])
    assert any(r['asset'].startswith('unsupported:') and r['verdict'] == 'UNVERIFIED' for r in rep['assets'])
def test_nc_roundtrip_and_schema():
    d = cbom.build({'proto:tls1.3', 'suite:TLS_AES_256_GCM_SHA384', 'group:x25519', 'certkey:RSA-2048', 'kdf:PBKDF2-HMAC-SHA512', 'alg:AES-256-CBC'}, 'deployment', attrs={'kdf:PBKDF2-HMAC-SHA512': {'iterations': '101'}})
    assert cbom.validate(d) is None
    p = cbom.parse(d); assert p['ambiguous'] == set() and p['unsupported'] == [] and p['attrs'] == {'kdf:PBKDF2-HMAC-SHA512': {'iterations': '101'}}

# --- v0.6 final-review counterexamples ---
def test_r12_record_signature_requires_libssl_provenance():
    s = {'contexts': {'enc:AES-256-GCM@libpayload.so#tls13-seq-nonce': {'contexts': 1, 'done': 4}, 'enc:AES-128-GCM@libpayload.so#tls12-record': {'contexts': 1, 'done': 1}}}
    b = engine.behaviour_assets(s, 'drv', tls_modules=('libssl.so.3',))
    assert b['alg:AES-256-GCM']['purposes'] == {'unknown'} and b['alg:AES-128-GCM']['purposes'] == {'unknown'}
    assert any('not from libssl' in o for o in b['alg:AES-256-GCM']['observations'])
def test_r13_integrity_failure_yields_no_behaviour_evidence():
    assert engine.behaviour_assets({'status': 'integrity_failure', 'kdf': [{'md': 'SHA512', 'iter': 101, 'caller': 'm'}],
                                    'contexts': {'enc:AES-256-GCM@libssl.so.3#tls13-seq-nonce': {'contexts': 1, 'done': 4}}}, 'm') == {}
def test_r14_inventory_and_deployment_survive_without_behaviour():
    r = V(engine.reconcile({'suite:TLS_X_OK'}, INV, {'suite:TLS_X_OK': 'enabled'}, engine.behaviour_assets({'status': 'integrity_failure'}, 'm'), 'deployment'), 'suite:TLS_X_OK')
    assert r['verdict'] == 'SUPPORTED' and r['P_lib'] == 'present'
