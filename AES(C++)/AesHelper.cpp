#include "AesHelper.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <QDebug>

QString AesHelper::s_lastError;

QByteArray AesHelper::encrypt(const QByteArray &plaintext, const QString &password, Mode mode)
{
    s_lastError.clear();
    if (plaintext.isEmpty() || password.isEmpty()) {
        s_lastError = "Plaintext and password must not be empty.";
        return QByteArray();
    }

    const EVP_CIPHER *cipher = (mode == Mode::AES_256_CBC) ? EVP_aes_256_cbc() : EVP_aes_128_cbc();
    const int keyLen = (mode == Mode::AES_256_CBC) ? 32 : 16;
    const int ivLen = 16;

    QByteArray salt(8, 0);
    if (RAND_bytes(reinterpret_cast<unsigned char *>(salt.data()), salt.size()) != 1) {
        s_lastError = "Failed to generate random salt.";
        return QByteArray();
    }

    QByteArray key, iv;
    if (!deriveKeyAndIv(password.toUtf8(), salt, key, iv, keyLen)) {
        return QByteArray();
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        s_lastError = "Failed to create cipher context.";
        return QByteArray();
    }

    if (EVP_EncryptInit_ex(ctx, cipher, nullptr,
                           reinterpret_cast<const unsigned char *>(key.constData()),
                           reinterpret_cast<const unsigned char *>(iv.constData())) != 1) {
        s_lastError = "EVP_EncryptInit_ex failed.";
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray();
    }

    const int blockSize = EVP_CIPHER_block_size(cipher);
    QByteArray ciphertext(plaintext.size() + blockSize, 0);
    int outLen = 0, tmpLen = 0;

    if (EVP_EncryptUpdate(ctx,
                          reinterpret_cast<unsigned char *>(ciphertext.data()), &outLen,
                          reinterpret_cast<const unsigned char *>(plaintext.constData()),
                          plaintext.size()) != 1) {
        s_lastError = "EVP_EncryptUpdate failed.";
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray();
    }

    if (EVP_EncryptFinal_ex(ctx,
                            reinterpret_cast<unsigned char *>(ciphertext.data()) + outLen,
                            &tmpLen) != 1) {
        s_lastError = "EVP_EncryptFinal_ex failed.";
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray();
    }
    outLen += tmpLen;
    ciphertext.resize(outLen);
    EVP_CIPHER_CTX_free(ctx);

    // Format: salt (8) + iv (16) + ciphertext
    QByteArray result = salt + iv + ciphertext;
    return result.toBase64();
}

QByteArray AesHelper::decrypt(const QByteArray &encryptedBase64, const QString &password, Mode mode)
{
    s_lastError.clear();
    if (encryptedBase64.isEmpty() || password.isEmpty()) {
        s_lastError = "Encrypted data and password must not be empty.";
        return QByteArray();
    }

    QByteArray raw = QByteArray::fromBase64(encryptedBase64);
    const int saltLen = 8, ivLen = 16;
    if (raw.size() < saltLen + ivLen) {
        s_lastError = "Invalid encrypted data (too short).";
        return QByteArray();
    }

    QByteArray salt = raw.left(saltLen);
    QByteArray iv = raw.mid(saltLen, ivLen);
    QByteArray ciphertext = raw.mid(saltLen + ivLen);

    const EVP_CIPHER *cipher = (mode == Mode::AES_256_CBC) ? EVP_aes_256_cbc() : EVP_aes_128_cbc();
    const int keyLen = (mode == Mode::AES_256_CBC) ? 32 : 16;

    QByteArray key;
    QByteArray derivedIv;
    if (!deriveKeyAndIv(password.toUtf8(), salt, key, derivedIv, keyLen)) {
        return QByteArray();
    }
    (void)derivedIv;
    const unsigned char *ivPtr = reinterpret_cast<const unsigned char *>(iv.constData());

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        s_lastError = "Failed to create cipher context.";
        return QByteArray();
    }

    if (EVP_DecryptInit_ex(ctx, cipher, nullptr,
                          reinterpret_cast<const unsigned char *>(key.constData()),
                          ivPtr) != 1) {
        s_lastError = "EVP_DecryptInit_ex failed.";
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray();
    }

    QByteArray plaintext(ciphertext.size() + 16, 0);
    int outLen = 0, tmpLen = 0;

    if (EVP_DecryptUpdate(ctx,
                          reinterpret_cast<unsigned char *>(plaintext.data()), &outLen,
                          reinterpret_cast<const unsigned char *>(ciphertext.constData()),
                          ciphertext.size()) != 1) {
        s_lastError = "EVP_DecryptUpdate failed.";
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray();
    }

    if (EVP_DecryptFinal_ex(ctx,
                            reinterpret_cast<unsigned char *>(plaintext.data()) + outLen,
                            &tmpLen) != 1) {
        s_lastError = "Wrong password or corrupted data.";
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray();
    }
    outLen += tmpLen;
    plaintext.resize(outLen);
    EVP_CIPHER_CTX_free(ctx);
    return plaintext;
}

bool AesHelper::deriveKeyAndIv(const QByteArray &password, const QByteArray &salt,
                               QByteArray &outKey, QByteArray &outIv, int keyLenBytes)
{
    const int ivLen = 16;
    outKey.resize(keyLenBytes);
    outIv.resize(ivLen);

    // Key: PBKDF2-HMAC-SHA256 (works on OpenSSL 1.1 and 3.x)
    if (PKCS5_PBKDF2_HMAC(password.constData(), password.size(),
                          reinterpret_cast<const unsigned char *>(salt.constData()), salt.size(),
                          10000, EVP_sha256(), keyLenBytes,
                          reinterpret_cast<unsigned char *>(outKey.data())) != 1) {
        s_lastError = "Key derivation (PBKDF2) failed.";
        return false;
    }
    // IV: first 16 bytes of SHA256(key + salt)
    unsigned char ivHash[32];
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    const EVP_MD *md = EVP_sha256();
    EVP_DigestInit_ex(mdctx, md, nullptr);
    EVP_DigestUpdate(mdctx, outKey.constData(), outKey.size());
    EVP_DigestUpdate(mdctx, salt.constData(), salt.size());
    EVP_DigestFinal_ex(mdctx, ivHash, nullptr);
    EVP_MD_CTX_free(mdctx);
    outIv = QByteArray(reinterpret_cast<char *>(ivHash), ivLen);
    return true;
}

QString AesHelper::lastError()
{
    return s_lastError;
}
