#include "backend.h"
#include "oauthservice.h"
#include <QGuiApplication>
#include <QQmlComponent>
#include <QQmlContext>
#include <QQmlEngine>
#include <QTimer>

#define CHECK(x) do { if (!(x)) { qCritical("WebDAV UI check failed: %s", #x); return 1; } } while (0)

int main(int argc, char** argv) {
    CHECK((argc == 3 || argc == 4) && qEnvironmentVariableIsSet("CR_DAV_TEST_SANDBOX"));
    QGuiApplication app(argc, argv);
    Backend backend;
    OAuthService oauth;
    backend.setOAuthService(&oauth);
    QQmlEngine engine;
    engine.rootContext()->setContextProperty("backend", &backend);
    engine.rootContext()->setContextProperty("oauth", &oauth);
    QQmlComponent component(&engine, QUrl::fromLocalFile(QStringLiteral(DAV_PAGE)));
    std::unique_ptr<QObject> page(component.create());
    if (!page) qCritical() << component.errorString();
    CHECK(page && backend.providerName() == "local");
    auto combo = page->findChild<QObject*>("providerCombo");
    auto endpoint = page->findChild<QObject*>("davEndpoint");
    auto anon = page->findChild<QObject*>("davAnonymous");
    auto allowHttp = page->findChild<QObject*>("davAllowHttp");
    auto save = page->findChild<QObject*>("providerSave");
    auto test = page->findChild<QObject*>("davTest");
    CHECK(combo && endpoint && anon && allowHttp && save && test);
    int idx = combo->property("count").toInt() - 1;
    combo->setProperty("currentIndex", idx);
    CHECK(QMetaObject::invokeMethod(combo, "activated", Q_ARG(int, idx)));
    CHECK(backend.providerName() == "local");
    anon->setProperty("checked", true);
    auto click = [&](QObject* button, const char* url, bool shouldPass, bool shouldSave) {
        endpoint->setProperty("text", QString::fromUtf8(url));
        QEventLoop loop;
        bool done = false;
        QTimer::singleShot(15000, &loop, &QEventLoop::quit);
        QObject::connect(&backend, &Backend::webDavFinished, &loop, [&](bool saved, bool ok, const QString& message) {
            done = shouldPass == ok && shouldSave == saved;
            if (!done) qCritical() << message;
            loop.quit();
        });
        if (!QMetaObject::invokeMethod(button, "clicked")) return false;
        if (!done) loop.exec();
        return done;
    };
    CHECK(click(save, argv[2], false, false) && backend.providerName() == "local");
    CHECK(click(test, argv[1], true, false) && backend.providerName() == "local");
    CHECK(click(save, argv[1], true, true) && backend.providerName() == "webdav");
    CHECK(backend.providerAuthenticated() && !backend.webDavProfile().isEmpty());
    auto previous = backend.webDavProfile();
    CHECK(click(save, argv[2], false, false) && backend.webDavProfile() == previous);
    if (argc == 4) {
        CHECK(!allowHttp->property("checked").toBool());
        CHECK(click(save, argv[3], false, false) && backend.webDavProfile() == previous);
        allowHttp->setProperty("checked", true);
        CHECK(click(save, argv[3], true, true));
        previous = backend.webDavProfile();
        CHECK(previous.value("allow_insecure_http").toBool());
        CHECK(allowHttp->property("checked").toBool());
        endpoint->setProperty("text", QString::fromUtf8(argv[1]));
        CHECK(!allowHttp->property("checked").toBool());
    }
    Backend reloaded;
    CHECK(reloaded.providerName() == "webdav" && reloaded.webDavProfile() == previous);
    reloaded.setProviderName("local");
    CHECK(reloaded.providerPath().isEmpty());
    return 0;
}
