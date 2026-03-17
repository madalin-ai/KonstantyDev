#ifndef AESHELPER_H
#define AESHELPER_H

#include <QByteArray>
#include <QString>

class AesHelper
{
public:
    enum class Mode { AES_128_CBC, AES_256_CBC };

    // Encrypt plaintext with password. Returns base64-encoded: salt + iv + ciphertext.
    // Returns empty QByteArray on error.
    static QByteArray encrypt(const QByteArray &plaintext, const QString &password, Mode mode = Mode::AES_256_CBC);

    // Decrypt data (base64-encoded salt + iv + ciphertext). Returns plaintext or empty on error.
    static QByteArray decrypt(const QByteArray &encryptedBase64, const QString &password, Mode mode = Mode::AES_256_CBC);

    static QString lastError();
private:
    static QString s_lastError;
    static bool deriveKeyAndIv(const QByteArray &password, const QByteArray &salt,
                               QByteArray &outKey, QByteArray &outIv, int keyLenBytes);
};

#endif // AESHELPER_H
