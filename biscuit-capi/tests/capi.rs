/*
 * Copyright (c) 2019 Geoffroy Couprie <contact@geoffroycouprie.com> and Contributors to the Eclipse Foundation.
 * SPDX-License-Identifier: Apache-2.0
 */
use inline_c::assert_c;

#[test]
fn build() {
    (assert_c! {
            #include <stdio.h>
            #include <string.h>
            #include <inttypes.h>
            #include "biscuit_auth.h"

            int main() {
                char *seed = "abcdefghabcdefghabcdefghabcdefgh";

                PrivateKey * root_kp = key_pair_new((const uint8_t *) seed, strlen(seed), 0);
                printf("key_pair creation error? %s\n", error_message());
                PublicKey* root = key_pair_public(root_kp);

                BiscuitBuilder* b = biscuit_builder();
                printf("builder creation error? %s\n", error_message());
                biscuit_builder_add_fact(b, "right(\"file1\", \"read\")");

                printf("builder add authority error? %s\n", error_message());

                Biscuit * biscuit = biscuit_builder_build(b, root_kp, (const uint8_t * ) seed, strlen(seed));
                printf("biscuit creation error? %s\n", error_message());

                BlockBuilder* bb = create_block();
                block_builder_add_check(bb, "check if operation(\"read\")");
                block_builder_add_fact(bb, "hello(\"world\")");
                printf("builder add check error? %s\n", error_message());

                char *seed2 = "ijklmnopijklmnopijklmnopijklmnop";

                PrivateKey * kp2 = key_pair_new((const uint8_t *) seed2, strlen(seed2), 0);

                Biscuit* b2 = biscuit_append_block(biscuit, bb, kp2);
                printf("biscuit append error? %s\n", error_message());

                AuthorizerBuilder * ab = authorizer_builder();
                printf("authorizer builder creation error? %s\n", error_message());

                authorizer_builder_add_check(ab, "check if right(\"efgh\")");
                printf("authorizer builder add check error? %s\n", error_message());

                authorizer_builder_add_policy(ab, "allow if true");
                printf("authorizer builder add policy error? %s\n", error_message());

                Authorizer * authorizer = authorizer_builder_build(ab, b2);
                printf("authorizer creation error? %s\n", error_message());

                if(!authorizer_authorize(authorizer)) {
                    printf("authorizer error(code = %d): %s\n", error_kind(), error_message());

                    if(error_kind() == LogicUnauthorized) {
                        uint64_t error_count = error_check_count();
                        printf("failed checks (%" PRIu64 "):\n", error_count);

                        for(uint64_t i = 0; i < error_count; i++) {
                            if(error_check_is_authorizer(i)) {
                                uint64_t check_id = error_check_id(i);
                                const char* rule = error_check_rule(i);

                                printf("  Authorizer check %" PRIu64 ": %s\n", check_id, rule);
                            } else {
                                uint64_t check_id = error_check_id(i);
                                uint64_t block_id = error_check_block_id(i);
                                const char* rule = error_check_rule(i);
                                printf("  Block %" PRIu64 ", check %" PRIu64 ": %s\n", block_id, check_id, rule);
                            }

                        }
                    }
                } else {
                    printf("authorizer succeeded\n");
                }
                char* world_print = authorizer_print(authorizer);
                printf("authorizer world:\n%s\n", world_print);
                string_free(world_print);

                uint64_t sz = biscuit_serialized_size(b2);
                printf("serialized size: %" PRIu64 "\n", sz);
                uint8_t * buffer = malloc(sz);
                uint64_t written = biscuit_serialize(b2, buffer);
                printf("wrote %" PRIu64 " bytes\n", written);

                const char *biscuit_source = biscuit_print_block_source(b2, 0);
                printf("biscuit block 0 source: %s\n", biscuit_source);

                uintptr_t count = biscuit_block_count(b2);
                printf("biscuit block count: %" PRIuPTR "\n", count);

                char *block_context_0 = biscuit_block_context(b2, 0);
                printf("biscuit block 0 context: %s\n", block_context_0);

                free(buffer);
                authorizer_free(authorizer);
                block_builder_free(bb);
                biscuit_free(b2);
                key_pair_free(kp2);
                biscuit_free(biscuit);
                public_key_free(root);
                key_pair_free(root_kp);

                return 0;
            }
        })
        .success()
        .stdout(
            r#"key_pair creation error? (null)
builder creation error? (null)
builder add authority error? (null)
biscuit creation error? (null)
builder add check error? (null)
biscuit append error? (null)
authorizer builder creation error? (null)
authorizer builder add check error? (null)
authorizer builder add policy error? (null)
authorizer creation error? (null)
authorizer error(code = 21): authorization failed: an allow policy matched (policy index: 0), and the following checks failed: Check n°0 in authorizer: check if right("efgh"), Check n°0 in block n°1: check if operation("read")
failed checks (2):
  Authorizer check 0: check if right("efgh")
  Block 1, check 0: check if operation("read")
authorizer world:
// Facts:
// origin: 0
right("file1", "read");
// origin: 1
hello("world");

// Checks:
// origin: 1
check if operation("read");
// origin: authorizer
check if right("efgh");

// Policies:
allow if true;

serialized size: 322
wrote 322 bytes
biscuit block 0 source: right("file1", "read");

biscuit block count: 2
biscuit block 0 context: (null)
"#,
        );
}

#[test]
fn serialize_keys() {
    (assert_c! {
        #include <stdio.h>
        #include <string.h>
        #include "biscuit_auth.h"

        int main() {
            char *seed = "abcdefghabcdefghabcdefghabcdefgh";
            uint8_t * priv_buf = malloc(32);
            uint8_t * pub_buf = malloc(32);


            PrivateKey * kp = key_pair_new((const uint8_t *) seed, strlen(seed), 0);
            printf("key_pair creation error? %s\n", error_message());
            PublicKey * pubkey = key_pair_public(kp);

            key_pair_serialize(kp, priv_buf);
            public_key_serialize(pubkey, pub_buf);

            const char * pub_pem = public_key_to_pem(pubkey);
            printf("public key pem: %s\n", pub_pem);

            PublicKey * pubkey2 = public_key_from_pem(pub_pem);
            if (pubkey2 == NULL) {
                printf("public key from pem error %s\n", error_message());
            }

            string_free((char*) pub_pem);

            const char * kp_pem = key_pair_to_pem(kp);
            printf("key pair pem: %s\n", kp_pem);

            PrivateKey * kp2 = key_pair_from_pem(kp_pem);

            if (kp2 == NULL) {
                printf("key pair from pem error %s\n", error_message());
            }

            string_free((char*) kp_pem);

            if (!public_key_equals(pubkey, pubkey2)) {
                printf("public keys are not equal\n");
            }

            public_key_free(pubkey);
            public_key_free(pubkey2);
            key_pair_free(kp);
            key_pair_free(kp2);
        }
    })
    .success()
    .stdout(
        r#"key_pair creation error? (null)
public key pem: -----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAou4Yi/AQUWXCun1Je7PArhkbH9XCgBMLpoWkGYSGfzs=
-----END PUBLIC KEY-----

key pair pem: -----BEGIN PRIVATE KEY-----
MFECAQEwBQYDK2VwBCIEIG93x/199PgIfDH893BO6zbtChlphk8sXd27GuNXfVgG
gSEAou4Yi/AQUWXCun1Je7PArhkbH9XCgBMLpoWkGYSGfzs=
-----END PRIVATE KEY-----

"#,
    );
}

#[test]
fn raw_key_roundtrip_all_algorithms() {
    (assert_c! {
        #include <stdio.h>
        #include <string.h>
        #include "biscuit_auth.h"

        int main() {
            char *seed = "abcdefghabcdefghabcdefghabcdefgh";
            SignatureAlgorithm algorithms[3] = { Ed25519, Secp256r1, Secp384r1 };

            for (int i = 0; i < 3; i++) {
                PrivateKey * kp = key_pair_new((const uint8_t *) seed, strlen(seed), algorithms[i]);
                PublicKey * pubkey = key_pair_public(kp);

                SignatureAlgorithm kp_alg;
                SignatureAlgorithm pub_alg;
                if (!key_pair_algorithm(kp, &kp_alg) || !public_key_algorithm(pubkey, &pub_alg)) {
                    printf("algorithm error: %s\n", error_message());
                    return 1;
                }

                uint8_t priv_buf[64];
                uint8_t pub_buf[64];
                size_t priv_len = key_pair_serialize(kp, priv_buf);
                size_t pub_len = public_key_serialize(pubkey, pub_buf);

                PrivateKey * kp2 = key_pair_deserialize(priv_buf, kp_alg);
                PublicKey * pubkey2 = public_key_deserialize(pub_buf, pub_alg);
                if (kp2 == NULL || pubkey2 == NULL) {
                    printf("deserialize error: %s\n", error_message());
                    return 1;
                }

                PublicKey * pubkey3 = key_pair_public(kp2);
                printf("algorithm %d: private %zu bytes, public %zu bytes, roundtrip %s\n",
                    (int) kp_alg, priv_len, pub_len,
                    (kp_alg == algorithms[i] && pub_alg == algorithms[i]
                        && public_key_equals(pubkey, pubkey2)
                        && public_key_equals(pubkey, pubkey3)) ? "ok" : "FAILED");

                public_key_free(pubkey);
                public_key_free(pubkey2);
                public_key_free(pubkey3);
                key_pair_free(kp);
                key_pair_free(kp2);
            }

            if (key_pair_algorithm(NULL, NULL) || public_key_algorithm(NULL, NULL)) {
                printf("NULL key should be an error\n");
            }
            if (key_pair_serialize(NULL, NULL) != 0 || public_key_serialize(NULL, NULL) != 0) {
                printf("NULL serialize should return 0\n");
            }
            if (key_pair_deserialize(NULL, Ed25519) != NULL || public_key_deserialize(NULL, Ed25519) != NULL) {
                printf("NULL deserialize should return NULL\n");
            }
        }
    })
    .success()
    .stdout(
        r#"algorithm 0: private 32 bytes, public 32 bytes, roundtrip ok
algorithm 1: private 32 bytes, public 33 bytes, roundtrip ok
algorithm 2: private 48 bytes, public 49 bytes, roundtrip ok
"#,
    );
}

#[test]
fn errors_are_reported() {
    (assert_c! {
        #include <stdio.h>
        #include <string.h>
        #include "biscuit_auth.h"

        int main() {
            char *seed = "abcdefghabcdefghabcdefghabcdefgh";
            PrivateKey * root_kp = key_pair_new((const uint8_t *) seed, strlen(seed), 0);
            PublicKey * root = key_pair_public(root_kp);

            const char * garbage = "not a biscuit";
            Biscuit * biscuit = biscuit_from((const uint8_t *) garbage, strlen(garbage), root);
            if (biscuit == NULL) {
                printf("biscuit_from error(code = %d): %s\n", error_kind(), error_message());
            } else {
                printf("biscuit_from unexpectedly succeeded\n");
            }

            BiscuitBuilder * b = biscuit_builder();
            Biscuit * b2 = biscuit_builder_build(b, root_kp, (const uint8_t *) seed, 4);
            if (b2 == NULL) {
                printf("biscuit_builder_build error(code = %d): %s\n", error_kind(), error_message());
            } else {
                printf("biscuit_builder_build unexpectedly succeeded\n");
            }

            biscuit_builder_free(b);
            public_key_free(root);
            key_pair_free(root_kp);
            return 0;
        }
    })
    .success()
    .stdout(
        r#"biscuit_from error(code = 8): error deserializing or verifying the token: could not deserialize the wrapper object
biscuit_builder_build error(code = 1): invalid argument
"#,
    );
}

#[test]
fn seal_all_algorithms() {
    (assert_c! {
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include "biscuit_auth.h"

        int main() {
            char *seed = "abcdefghabcdefghabcdefghabcdefgh";
            SignatureAlgorithm algorithms[3] = { Ed25519, Secp256r1, Secp384r1 };

            for (int i = 0; i < 3; i++) {
                PrivateKey * root_kp = key_pair_new((const uint8_t *) seed, strlen(seed), algorithms[i]);
                PublicKey * root = key_pair_public(root_kp);

                BiscuitBuilder * b = biscuit_builder();
                biscuit_builder_add_fact(b, "right(\"file1\", \"read\")");
                Biscuit * biscuit = biscuit_builder_build(b, root_kp, (const uint8_t *) seed, strlen(seed));

                BlockBuilder * bb = create_block();
                block_builder_add_check(bb, "check if operation(\"read\")");
                Biscuit * attenuated = biscuit_append_block(biscuit, bb, root_kp);

                Biscuit * tokens[2] = { biscuit, attenuated };
                for (int j = 0; j < 2; j++) {
                    uintptr_t unsealed_size = biscuit_serialized_size(tokens[j]);
                    uintptr_t sealed_size = biscuit_sealed_size(tokens[j]);
                    uint8_t * buffer = malloc(sealed_size);
                    uintptr_t written = biscuit_serialize_sealed(tokens[j], buffer);

                    Biscuit * sealed = biscuit_from(buffer, written, root);
                    if (sealed == NULL) {
                        printf("algorithm %d, %d blocks: parse error: %s\n", (int) algorithms[i], j + 1, error_message());
                        return 1;
                    }

                    BlockBuilder * bb2 = create_block();
                    block_builder_add_check(bb2, "check if true");
                    Biscuit * appended = biscuit_append_block(sealed, bb2, root_kp);

                    printf("algorithm %d, %d blocks: size %s, blocks %s, append %s\n",
                        (int) algorithms[i], j + 1,
                        (written == sealed_size && sealed_size > unsealed_size) ? "ok" : "FAILED",
                        biscuit_block_count(sealed) == (uintptr_t) (j + 1) ? "ok" : "FAILED",
                        appended == NULL ? "rejected" : "FAILED");

                    block_builder_free(bb2);
                    biscuit_free(sealed);
                    free(buffer);
                }

                block_builder_free(bb);
                biscuit_free(attenuated);
                biscuit_free(biscuit);
                public_key_free(root);
                key_pair_free(root_kp);
            }

            return 0;
        }
    })
    .success()
    .stdout(
        r#"algorithm 0, 1 blocks: size ok, blocks ok, append rejected
algorithm 0, 2 blocks: size ok, blocks ok, append rejected
algorithm 1, 1 blocks: size ok, blocks ok, append rejected
algorithm 1, 2 blocks: size ok, blocks ok, append rejected
algorithm 2, 1 blocks: size ok, blocks ok, append rejected
algorithm 2, 2 blocks: size ok, blocks ok, append rejected
"#,
    );
}
