#include "MainWindow.h"
#include "AesHelper.h"
#include <QMessageBox>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QGroupBox>
#include <QFormLayout>
#include <QApplication>
#include <QFont>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
{
    setupUi();
    setWindowTitle(tr("AES Encrypt & Decrypt"));
    resize(720, 520);
}

MainWindow::~MainWindow() = default;

void MainWindow::setupUi()
{
    QWidget *central = new QWidget(this);
    setCentralWidget(central);
    QVBoxLayout *mainLayout = new QVBoxLayout(central);
    mainLayout->setSpacing(12);
    mainLayout->setContentsMargins(16, 16, 16, 16);

    // Password and mode
    QGroupBox *optionsBox = new QGroupBox(tr("Options"));
    QFormLayout *formLayout = new QFormLayout(optionsBox);
    m_passwordEdit = new QLineEdit(this);
    m_passwordEdit->setPlaceholderText(tr("Enter password..."));
    m_passwordEdit->setEchoMode(QLineEdit::Password);
    m_passwordEdit->setMinimumWidth(280);
    formLayout->addRow(tr("Password:"), m_passwordEdit);

    m_modeCombo = new QComboBox(this);
    m_modeCombo->addItem(tr("AES-256-CBC"), static_cast<int>(AesHelper::Mode::AES_256_CBC));
    m_modeCombo->addItem(tr("AES-128-CBC"), static_cast<int>(AesHelper::Mode::AES_128_CBC));
    formLayout->addRow(tr("Mode:"), m_modeCombo);
    mainLayout->addWidget(optionsBox);

    // Input
    QGroupBox *inputBox = new QGroupBox(tr("Input (plain text or base64 ciphertext)"));
    QVBoxLayout *inputLayout = new QVBoxLayout(inputBox);
    m_inputEdit = new QPlainTextEdit(this);
    m_inputEdit->setPlaceholderText(tr("Enter text to encrypt or base64-encoded data to decrypt..."));
    m_inputEdit->setMinimumHeight(120);
    m_inputEdit->setFont(QFont("Consolas", 10));
    inputLayout->addWidget(m_inputEdit);
    mainLayout->addWidget(inputBox);

    // Buttons
    QHBoxLayout *btnLayout = new QHBoxLayout();
    btnLayout->addStretch();
    m_encryptBtn = new QPushButton(tr("Encrypt"));
    m_encryptBtn->setMinimumWidth(100);
    m_decryptBtn = new QPushButton(tr("Decrypt"));
    m_decryptBtn->setMinimumWidth(100);
    m_clearBtn = new QPushButton(tr("Clear"));
    m_clearBtn->setMinimumWidth(80);
    connect(m_encryptBtn, &QPushButton::clicked, this, &MainWindow::onEncrypt);
    connect(m_decryptBtn, &QPushButton::clicked, this, &MainWindow::onDecrypt);
    connect(m_clearBtn, &QPushButton::clicked, this, &MainWindow::onClear);
    btnLayout->addWidget(m_encryptBtn);
    btnLayout->addWidget(m_decryptBtn);
    btnLayout->addWidget(m_clearBtn);
    btnLayout->addStretch();
    mainLayout->addLayout(btnLayout);

    // Output
    QGroupBox *outputBox = new QGroupBox(tr("Output"));
    QVBoxLayout *outputLayout = new QVBoxLayout(outputBox);
    m_outputEdit = new QPlainTextEdit(this);
    m_outputEdit->setReadOnly(true);
    m_outputEdit->setPlaceholderText(tr("Result will appear here..."));
    m_outputEdit->setMinimumHeight(120);
    m_outputEdit->setFont(QFont("Consolas", 10));
    outputLayout->addWidget(m_outputEdit);
    mainLayout->addWidget(outputBox);

    m_statusLabel = new QLabel(this);
    m_statusLabel->setStyleSheet("color: #666;");
    mainLayout->addWidget(m_statusLabel);
}

void MainWindow::onEncrypt()
{
    QString password = m_passwordEdit->text().trimmed();
    if (password.isEmpty()) {
        showError(tr("Please enter a password."));
        return;
    }
    QByteArray plain = m_inputEdit->toPlainText().toUtf8();
    if (plain.isEmpty()) {
        showError(tr("Please enter text to encrypt."));
        return;
    }
    auto mode = static_cast<AesHelper::Mode>(m_modeCombo->currentData().toInt());
    QByteArray result = AesHelper::encrypt(plain, password, mode);
    if (result.isEmpty()) {
        showError(AesHelper::lastError());
        return;
    }
    m_outputEdit->setPlainText(QString::fromUtf8(result));
    m_statusLabel->setText(tr("Encrypted successfully. Output is base64-encoded."));
}

void MainWindow::onDecrypt()
{
    QString password = m_passwordEdit->text().trimmed();
    if (password.isEmpty()) {
        showError(tr("Please enter a password."));
        return;
    }
    QByteArray encrypted = m_inputEdit->toPlainText().trimmed().toUtf8();
    if (encrypted.isEmpty()) {
        showError(tr("Please enter base64-encoded data to decrypt."));
        return;
    }
    auto mode = static_cast<AesHelper::Mode>(m_modeCombo->currentData().toInt());
    QByteArray result = AesHelper::decrypt(encrypted, password, mode);
    if (result.isEmpty()) {
        showError(AesHelper::lastError());
        return;
    }
    m_outputEdit->setPlainText(QString::fromUtf8(result));
    m_statusLabel->setText(tr("Decrypted successfully."));
}

void MainWindow::onClear()
{
    m_inputEdit->clear();
    m_outputEdit->clear();
    m_statusLabel->clear();
}

void MainWindow::showError(const QString &msg)
{
    QMessageBox::warning(this, tr("AES-QT"), msg);
    m_statusLabel->setText(tr("Error: %1").arg(msg));
}
