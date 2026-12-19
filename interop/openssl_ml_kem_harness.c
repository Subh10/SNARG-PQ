#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned char *read_file(const char *path, size_t *length) {
    FILE *file = fopen(path, "rb");
    long size;
    unsigned char *data;
    if (file == NULL || fseek(file, 0, SEEK_END) != 0 ||
        (size = ftell(file)) < 0 || fseek(file, 0, SEEK_SET) != 0) {
        if (file != NULL) fclose(file);
        return NULL;
    }
    data = OPENSSL_malloc((size_t)size == 0 ? 1 : (size_t)size);
    if (data == NULL || fread(data, 1, (size_t)size, file) != (size_t)size) {
        OPENSSL_free(data);
        fclose(file);
        return NULL;
    }
    fclose(file);
    *length = (size_t)size;
    return data;
}

static int write_file(const char *path, const unsigned char *data, size_t length) {
    FILE *file = fopen(path, "wb");
    int ok;
    if (file == NULL) return 0;
    ok = fwrite(data, 1, length, file) == length && fclose(file) == 0;
    return ok;
}

static int encapsulate(const char *ek_path, const char *m_path,
                       const char *ct_path, const char *ss_path) {
    size_t ek_len = 0, m_len = 0, ct_len = 0, ss_len = 0;
    unsigned char *ek = read_file(ek_path, &ek_len);
    unsigned char *m = read_file(m_path, &m_len);
    unsigned char *ct = NULL, *ss = NULL;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    int ok = 0;

    if (ek == NULL || m == NULL || m_len != 32) goto end;
    key = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL, ek, ek_len);
    if (key == NULL) goto end;
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (ctx == NULL || EVP_PKEY_encapsulate_init(ctx, NULL) <= 0) goto end;

    params[0] = OSSL_PARAM_construct_octet_string("ikme", m, m_len);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(ctx, params) <= 0) goto end;
    if (EVP_PKEY_encapsulate(ctx, NULL, &ct_len, NULL, &ss_len) <= 0) goto end;

    ct = OPENSSL_malloc(ct_len);
    ss = OPENSSL_malloc(ss_len);
    if (ct == NULL || ss == NULL) goto end;
    if (EVP_PKEY_encapsulate(ctx, ct, &ct_len, ss, &ss_len) <= 0) goto end;
    if (!write_file(ct_path, ct, ct_len) || !write_file(ss_path, ss, ss_len)) goto end;
    ok = 1;
end:
    OPENSSL_free(ek); OPENSSL_free(m); OPENSSL_free(ct); OPENSSL_free(ss);
    EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(key);
    return ok;
}

static int decapsulate(const char *dk_path, const char *ct_path, const char *ss_path) {
    size_t dk_len = 0, ct_len = 0, ss_len = 0;
    unsigned char *dk = read_file(dk_path, &dk_len);
    unsigned char *ct = read_file(ct_path, &ct_len);
    unsigned char *ss = NULL;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    int ok = 0;

    if (dk == NULL || ct == NULL) goto end;
    key = EVP_PKEY_new_raw_private_key_ex(NULL, "ML-KEM-768", NULL, dk, dk_len);
    if (key == NULL) goto end;
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (ctx == NULL || EVP_PKEY_decapsulate_init(ctx, NULL) <= 0) goto end;
    if (EVP_PKEY_decapsulate(ctx, NULL, &ss_len, ct, ct_len) <= 0) goto end;
    ss = OPENSSL_malloc(ss_len);
    if (ss == NULL) goto end;
    if (EVP_PKEY_decapsulate(ctx, ss, &ss_len, ct, ct_len) <= 0) goto end;
    if (!write_file(ss_path, ss, ss_len)) goto end;
    ok = 1;
end:
    OPENSSL_free(dk); OPENSSL_free(ct); OPENSSL_free(ss);
    EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(key);
    return ok;
}

int main(int argc, char **argv) {
    int ok = 0;
    if (argc == 6 && strcmp(argv[1], "encap") == 0)
        ok = encapsulate(argv[2], argv[3], argv[4], argv[5]);
    else if (argc == 5 && strcmp(argv[1], "decap") == 0)
        ok = decapsulate(argv[2], argv[3], argv[4]);
    else {
        fprintf(stderr, "usage: harness encap ek m ciphertext secret | decap dk ciphertext secret\n");
        return 2;
    }
    if (!ok) {
        fprintf(stderr, "OpenSSL ML-KEM operation failed (version: %s)\n", OpenSSL_version(OPENSSL_VERSION));
        return 1;
    }
    return 0;
}
