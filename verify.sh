#!/usr/bin/env bash
# Check independent libraries and their consumers.
set -euo pipefail

cd "$(dirname "$0")"
if [ "${1:-}" != --labels ]; then
    : "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
    module=$(cd "$RATTLE_HOME/rattle" && pwd)
    flags=("--jobs=${RATTLE_JOBS:-3}" "--override_module=rattle=$module")
fi
targets=(
    //ascii:stack_ascii //bytes:stack_bytes //spans:stack_spans //math:stack_math
    //binary:stack_binary //linear:stack_linear //text:stack_text //queue:stack_queue
    //matrix:stack_matrix //frames:stack_frames //rle:stack_rle //numbers:stack_numbers
    //inverse:stack_inverse
    //calendar:stack_calendar
    //checksum:stack_checksum
    //slip:stack_slip
    //hex:stack_hex
    //crc:stack_crc
    //varint:stack_varint
    //bits:stack_bits
    //base64:stack_base64
    //sha256:stack_sha256
    //chacha20:stack_chacha20
    //tagcmp:stack_tagcmp
    //siphash:stack_siphash
    //hmac:stack_hmac
    //hkdf:stack_hkdf
    //poly1305:stack_poly1305
    //blake2s:stack_blake2s
    //aead:stack_aead
    //x25519:stack_x25519
    //sha512:stack_sha512
    //sha3:stack_sha3
    //ed25519:stack_ed25519
    //blake2b:stack_blake2b
    //minisig:stack_minisig
    //age:stack_age
    //shamir:stack_shamir
    //merkle:stack_merkle
    //scrypt:stack_scrypt
    //otp:stack_otp
    //agepass:stack_agepass
    //argon2:stack_argon2
    //base32:stack_base32
    //checkpoint:stack_checkpoint
    //hpke:stack_hpke
    //sshsig:stack_sshsig
    //jws:stack_jws
    //json:stack_json
    //phc:stack_phc
    //jwt:stack_jwt
    //jwk:stack_jwk
    //mldsa:stack_mldsa
    //p256:stack_p256
    //passkey:stack_passkey
    //mlkem:stack_mlkem
    //xwing:stack_xwing
    //enroll:stack_enroll
    //webhook:stack_webhook
    //paseto:stack_paseto
    //aesgcm:stack_aesgcm
    //cbor:stack_cbor
    //hmac512:stack_hmac512
    //hkdf512:stack_hkdf512
    //httpsig:stack_httpsig
    //cose:stack_cose
    //digest:stack_digest
    //botauth:stack_botauth
    //p256ct:stack_p256ct
    //p256sign:stack_p256sign
    //p256dh:stack_p256dh
    //webpush:stack_webpush
    //hpkep256:stack_hpkep256
    //cwt:stack_cwt
    //attest:stack_attest
    //ipaddr:stack_ipaddr
    //weburl:stack_weburl
    //codeflow:stack_codeflow
    //localgate:stack_localgate
    //mcpmeta:stack_mcpmeta
    //dpop:stack_dpop
    //examples/roundtrip:roundtrip //examples/frame:frame //examples/cursor:cursor
    //examples/stream:stream //examples/compressed_receiver:compressed_receiver
    //examples/sealed:sealed //examples/minisign:minisign_verify //examples/age:age_decrypt
    //examples/age_encrypt:age_encrypt //examples/minisign_sign:minisign_sign
    //examples/age_passphrase_encrypt:age_passphrase_encrypt
    //examples/age_passphrase_decrypt:age_passphrase_decrypt
    //examples/ssh_verify:ssh_verify
    //examples/log_check:log_check
)
executables=(
    //ascii/tests:ascii_vectors //math/tests:rsqrt_vectors //binary/tests:binary_vectors //linear/tests:linear_vectors
    //binary/tests/writer:writer_vectors //examples/stream/tests:stream_cases //examples/sealed/tests:sealed_cases //examples/signed_request:signed_request //text/tests:text_vectors
    //queue/tests:queue_vectors //matrix/tests:matrix_vectors //frames/tests:frame_vectors
    //rle/tests:rle_vectors //text/tests/utf8:utf8_vectors
    //spans/tests:spans_vectors
    //examples/compressed_receiver/tests:receiver_cases //inverse/tests:inverse_vectors
    //calendar/tests:calendar_vectors
    //checksum/tests:checksum_vectors
    //slip/tests:slip_vectors
    //hex/tests:hex_vectors
    //crc/tests:crc_vectors
    //varint/tests:varint_vectors
    //numbers/tests:numbers_vectors
    //bits/tests:bits_vectors
    //base64/tests:base64_vectors
    //sha256/tests:sha256_vectors
    //chacha20/tests:chacha20_vectors
    //tagcmp/tests:tagcmp_vectors
    //siphash/tests:siphash_vectors
    //hmac/tests:hmac_vectors
    //hkdf/tests:hkdf_vectors
    //poly1305/tests:poly1305_vectors
    //blake2s/tests:blake2s_vectors
    //aead/tests:aead_vectors
    //x25519/tests:x25519_vectors
    //sha512/tests:sha512_vectors
    //sha3/tests:sha3_vectors
    //ed25519/tests:ed25519_vectors
    //blake2b/tests:blake2b_vectors
    //minisig/tests:minisig_vectors
    //age/tests:age_vectors
    //shamir/tests:shamir_vectors
    //merkle/tests:merkle_vectors
    //scrypt/tests:scrypt_vectors
    //otp/tests:otp_vectors
    //agepass/tests:agepass_vectors
    //argon2/tests:argon2_vectors
    //base32/tests:base32_vectors
    //checkpoint/tests:checkpoint_vectors
    //hpke/tests:hpke_vectors
    //sshsig/tests:sshsig_vectors
    //jws/tests:jws_vectors
    //json/tests:json_vectors
    //phc/tests:phc_vectors
    //jwt/tests:jwt_vectors
    //jwk/tests:jwk_vectors
    //mldsa/tests:mldsa_vectors
    //p256/tests:p256_vectors
    //passkey/tests:passkey_vectors
    //mlkem/tests:mlkem_vectors
    //xwing/tests:xwing_vectors
    //enroll/tests:enroll_vectors
    //webhook/tests:webhook_vectors
    //paseto/tests:paseto_vectors
    //aesgcm/tests:aesgcm_vectors
    //cbor/tests:cbor_vectors
    //hmac512/tests:hmac512_vectors
    //hkdf512/tests:hkdf512_vectors
    //httpsig/tests:httpsig_vectors
    //cose/tests:cose_vectors
    //digest/tests:digest_vectors
    //botauth/tests:botauth_vectors
    //p256ct/tests:p256ct_vectors
    //p256sign/tests:p256sign_vectors
    //p256dh/tests:p256dh_vectors
    //webpush/tests:webpush_vectors
    //examples/push_message:push_message
    //hpkep256/tests:hpkep256_vectors
    //cwt/tests:cwt_vectors
    //attest/tests:attest_vectors
    //ipaddr/tests:ipaddr_vectors
    //weburl/tests:weburl_vectors
    //codeflow/tests:codeflow_vectors
    //localgate/tests:localgate_vectors
    //mcpmeta/tests:mcpmeta_vectors
    //dpop/tests:dpop_vectors
)

case "${1:-full}" in
    full)
        bazel --ignore_all_rc_files build --keep_going "${flags[@]}" "${targets[@]}" "${executables[@]}"
        for test in "${executables[@]}"; do
            bazel --ignore_all_rc_files run "${flags[@]}" "$test"
            echo "Passed $test"
        done
        ;;
    --trial)
        for target in "${targets[@]}" "${executables[@]}"; do
            bazel --ignore_all_rc_files run "${flags[@]}" "$target.dev"
        done
        echo "Incremental checks finished. Run bash verify.sh for the full verdict."
        ;;
    --labels)
        printf '%s\n' "${targets[@]}" "${executables[@]}"
        ;;
    *)
        echo "Usage: bash verify.sh [--trial | --labels]" >&2
        exit 2
        ;;
esac
