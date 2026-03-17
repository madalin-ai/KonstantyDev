#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QPlainTextEdit>
#include <QLineEdit>
#include <QComboBox>
#include <QPushButton>
#include <QLabel>

class MainWindow : public QMainWindow
{
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

private slots:
    void onEncrypt();
    void onDecrypt();
    void onClear();

private:
    void setupUi();
    void showError(const QString &msg);

    QPlainTextEdit *m_inputEdit;
    QPlainTextEdit *m_outputEdit;
    QLineEdit *m_passwordEdit;
    QComboBox *m_modeCombo;
    QPushButton *m_encryptBtn;
    QPushButton *m_decryptBtn;
    QPushButton *m_clearBtn;
    QLabel *m_statusLabel;
};

#endif // MAINWINDOW_H
