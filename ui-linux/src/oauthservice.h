#pragma once
#include <QObject>
#include <QString>
#include <QTcpServer>

// OAuth2 auth code flow with PKCE.

class OAuthService : public QObject
{
    Q_OBJECT

public:
    explicit OAuthService(QObject *parent = nullptr);
    ~OAuthService();

    Q_INVOKABLE void startAuth(const QString &provider, const QString &tokenPath);
    Q_INVOKABLE void startCustomGDriveAuth(const QString &clientId,
                                           const QString &clientSecret,
                                           const QString &tokenPath);
    Q_INVOKABLE void cancel();

signals:
    void authSucceeded(const QString &provider);
    void authFailed(const QString &provider, const QString &error);
    void customGDriveAuthReady(bool cloudFolderFound);
    void statusMessage(const QString &msg);
    void browserFailed(const QString &url);

private slots:
    void onNewConnection();

private:
    QString generateRandomString(int length);
    QString computeCodeChallenge(const QString &verifier);
    static QString computeOAuthClientHash(const QString &clientId);
    void startAuthInternal(const QString &provider,
                           const QString &tokenPath,
                           bool isCustomGDrive,
                           const QString &customClientId,
                           const QString &customClientSecret);
    void exchangeCodeForTokens(const QString &code, int retryCount = 0);
    void verifyCustomGDriveAccess(const QString &accessToken, const QString &tokenPath);

    QTcpServer *m_server = nullptr;
    QString m_provider;
    QString m_tokenPath;
    bool m_isCustomGDrive = false;
    QString m_customClientId;
    QString m_customClientSecret;
    QString m_state;
    QString m_codeVerifier;
    QString m_redirectUri;
    int m_port = 0;
};
