#include "deployer.h"
#include "utils.h"
#include "native_binary.h"
#include "steam_launcher.h"
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QCoreApplication>
#include <QTextStream>
#include <QProcessEnvironment>
#include <QSaveFile>
#include <QCryptographicHash>
#include <unistd.h>

static bool stageNativeBinary(const QString &source, QSaveFile &output,
                              QFileDevice::Permissions permissions)
{
    QFile input(source);
    if (!input.open(QIODevice::ReadOnly) || !output.open(QIODevice::WriteOnly))
        return false;
    while (!input.atEnd()) {
        const QByteArray chunk = input.read(64 * 1024);
        if (chunk.isEmpty() || output.write(chunk) != chunk.size())
            return false;
    }
    return input.error() == QFileDevice::NoError && output.setPermissions(permissions);
}

static QString getSoVersion(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return QString();

    QByteArray data = f.readAll();
    f.close();

    const char* p = data.constData();
    const char* end = p + data.size();
    
    for (; end - p >= 13; ++p) {
        if (p[0] >= '0' && p[0] <= '9' &&
            p[1] == '.' &&
            p[2] >= '0' && p[2] <= '9' &&
            p[3] == '.' &&
            p[4] >= '0' && p[4] <= '9' &&
            p[5] == '+') {
            const char* start = p;
            const char* q = p + 6;
            int hexCount = 0;
            while (q < end &&
                   ((*q >= '0' && *q <= '9') || (*q >= 'a' && *q <= 'f'))) {
                ++hexCount;
                ++q;
            }
            if (hexCount == 7) {
                if (end - q >= 6 &&
                    strncmp(q, "-dirty", 6) == 0) {
                    q += 6;
                }
                return QString::fromLatin1(start, q - start);
            }
            if (strncmp(p + 6, "unknown", 7) == 0) {
                return QString::fromLatin1(start, 13);
            }
        }
    }

    return QString();
}

Deployer::Deployer(QObject *parent)
    : QObject(parent)
{
    checkPrerequisites();
}

bool Deployer::slssteamInstalled() const { return m_slssteamInstalled; }
bool Deployer::headcrabInstalled() const { return m_headcrabInstalled; }
bool Deployer::alreadyDeployed() const { return m_alreadyDeployed; }
bool Deployer::updateAvailable() const { return m_updateAvailable; }
bool Deployer::slsCloudBlocked() const { return m_slsCloudBlocked; }
QString Deployer::statusMessage() const { return m_statusMessage; }
QString Deployer::bundledVersion() const { return m_bundledVersion; }
QString Deployer::deployedVersion() const { return m_deployedVersion; }

void Deployer::checkPrerequisites()
{
    QString home = realHomePath();

    QString slsDir = xdgDataHome() + "/SLSsteam";
    m_slssteamInstalled = QFile::exists(slsDir + "/SLSsteam.so");

    m_slsCloudBlocked = true;
    if (m_slssteamInstalled) {
        QStringList configPaths = {
            xdgConfigHome() + "/SLSsteam/config.yaml",
            home + "/.var/app/com.valvesoftware.Steam/.config/SLSsteam/config.yaml",
        };
        for (const auto &configPath : configPaths) {
            QFile f(configPath);
            if (!f.open(QIODevice::ReadOnly | QIODevice::Text))
                continue;
            QTextStream in(&f);
            while (!in.atEnd()) {
                QString line = in.readLine();
                QString trimmed = line.trimmed();
                const auto colonIdx = trimmed.indexOf(':');
                if (colonIdx >= 0 && trimmed.left(colonIdx).trimmed() == "DisableCloud") {
                    QString value = trimmed.mid(colonIdx + 1).trimmed();
                    const auto commentIdx = value.indexOf('#');
                    if (commentIdx >= 0) value = value.left(commentIdx).trimmed();
                    if (value.compare("no", Qt::CaseInsensitive) == 0 ||
                        value.compare("false", Qt::CaseInsensitive) == 0 ||
                        value == "0") {
                        m_slsCloudBlocked = false;
                    }
                    break;
                }
            }
            f.close();
            break;
        }
    }

    QString crDir = crDataDir();
    m_soDeployPath = crDir + "/cloud_redirect.so";
    m_cliDeployPath = crDir + "/cloud_redirect_cli";

    m_soSourcePath.clear();
    m_cliSourcePath.clear();
    QString appDir = QCoreApplication::applicationDirPath();
    QString bundledSo = QProcessEnvironment::systemEnvironment().value("CR_BUNDLED_SO");
    QString bundledCli = QProcessEnvironment::systemEnvironment().value("CR_BUNDLED_CLI");

    if (!bundledSo.isEmpty() && QFile::exists(bundledSo))
        m_soSourcePath = bundledSo;
    else if (QFile::exists(appDir + "/cloud_redirect.so"))
        m_soSourcePath = appDir + "/cloud_redirect.so";
    else if (QFile::exists("/app/share/cloud_redirect/cloud_redirect.so"))
        m_soSourcePath = "/app/share/cloud_redirect/cloud_redirect.so";
    else if (QFile::exists(xdgDataHome() + "/cloud_redirect/cloud_redirect.so"))
        m_soSourcePath = xdgDataHome() + "/cloud_redirect/cloud_redirect.so";

    if (!bundledCli.isEmpty() && QFile::exists(bundledCli))
        m_cliSourcePath = bundledCli;
    else if (QFile::exists(appDir + "/cloud_redirect_cli"))
        m_cliSourcePath = appDir + "/cloud_redirect_cli";
    else if (QFile::exists("/app/share/cloud_redirect/cloud_redirect_cli"))
        m_cliSourcePath = "/app/share/cloud_redirect/cloud_redirect_cli";
    else if (QFile::exists(xdgDataHome() + "/cloud_redirect/cloud_redirect_cli"))
        m_cliSourcePath = xdgDataHome() + "/cloud_redirect/cloud_redirect_cli";

    const int slsArch = NativeBinary::architecture(slsDir + "/SLSsteam.so");
    const int soArch = NativeBinary::architecture(m_soDeployPath);
    const int cliArch = NativeBinary::architecture(m_cliDeployPath);
    m_alreadyDeployed = slsArch != 0 && soArch == slsArch;
    m_installedFiles = QFile::exists(m_soDeployPath) || QFile::exists(m_cliDeployPath);

    m_headcrabInstalled = false;
    m_launcherPath.clear();
    QStringList nativeLaunchers;
    QString singleLauncher;
    const QStringList steamPaths = {
        home + "/.steam/steam/steam.sh",
        home + "/.local/share/Steam/steam.sh",
        xdgDataHome() + "/Steam/steam.sh",
        home + "/.var/app/com.valvesoftware.Steam/.local/share/Steam/steam.sh",
    };
    for (qsizetype i = 0; i < steamPaths.size(); ++i) {
        QFile f(steamPaths[i]);
        if (!QFileInfo(f).isFile() || !f.open(QIODevice::ReadOnly) || f.size() > 256 * 1024)
            continue;
        const auto content = f.readAll();
        if (content.contains("LD_AUDIT") && content.contains("SLSsteam.so"))
            m_headcrabInstalled = true;
        if (i < steamPaths.size() - 1) {
            const auto path = QFileInfo(f).canonicalFilePath();
            if (!path.isEmpty() && !nativeLaunchers.contains(path)) {
                nativeLaunchers.append(path);
                singleLauncher = steamPaths[i];
            }
        }
    }
    if (nativeLaunchers.size() == 1)
        m_launcherPath = singleLauncher;
    const auto launcher = SteamLauncher::inspect(m_launcherPath, m_soDeployPath);
    m_launcherConfigured = launcher == SteamLauncher::State::Configured;
    m_launcherRepairAvailable = m_alreadyDeployed && launcher == SteamLauncher::State::NeedsRepair;

    m_updateAvailable = false;
    m_bundledVersion = getSoVersion(m_soSourcePath);
    m_deployedVersion = getSoVersion(m_soDeployPath);
    
    const bool cliNeedsRepair = m_alreadyDeployed &&
        (!NativeBinary::compatible(m_cliDeployPath, m_soDeployPath) || !QFileInfo(m_cliDeployPath).isExecutable());
    if (m_alreadyDeployed && !m_soSourcePath.isEmpty()) {
        if (cliNeedsRepair) {
            m_updateAvailable = true;
        } else if (m_bundledVersion.isEmpty() || m_deployedVersion.isEmpty()) {
            QFile srcFile(m_soSourcePath);
            QFile dstFile(m_soDeployPath);
            if (srcFile.open(QIODevice::ReadOnly) && dstFile.open(QIODevice::ReadOnly)) {
                QByteArray srcHash = QCryptographicHash::hash(srcFile.readAll(), QCryptographicHash::Sha256);
                QByteArray dstHash = QCryptographicHash::hash(dstFile.readAll(), QCryptographicHash::Sha256);
                if (srcHash != dstHash)
                    m_updateAvailable = true;
            }
        } else if (m_bundledVersion != m_deployedVersion) {
            m_updateAvailable = true;
        }
    }

    if (!m_slssteamInstalled) {
        m_statusMessage = "SLSsteam is not installed. Please install SLSsteam first.";
    } else if (slsArch == 0) {
        m_statusMessage = "SLSsteam.so is empty or not a valid ELF library. Reinstall SLSsteam first.";
    } else if (QFile::exists(m_soDeployPath) && !m_alreadyDeployed) {
        if (soArch == 0) {
            m_statusMessage = "The deployed cloud_redirect.so is empty or invalid. Reinstall from this app.";
        } else {
            m_statusMessage = QString("The deployed library (%1-bit) does not match the installed SLSsteam architecture (%2-bit).")
                .arg(soArch).arg(slsArch);
        }
    } else if (cliNeedsRepair) {
        if (!QFile::exists(m_cliDeployPath)) {
            m_statusMessage = "The installed CLI is missing. Reinstall from this app.";
        } else if (cliArch == 0) {
            m_statusMessage = "The installed CLI is empty or invalid. Reinstall from this app.";
        } else if (cliArch != soArch) {
            m_statusMessage = QString("The installed CLI (%1-bit) does not match the deployed library (%2-bit).")
                .arg(cliArch).arg(soArch);
        } else {
            m_statusMessage = "The installed CLI is not executable. Reinstall from this app.";
        }
    } else if (m_updateAvailable) {
        m_statusMessage = "The bundled build differs from the installed build.";
    } else if (m_launcherRepairAvailable) {
        m_statusMessage = "Files installed. Use Repair Steam Launcher to configure automatic loading.";
    } else if (m_alreadyDeployed && m_launcherConfigured) {
        m_statusMessage = "Steam launcher configured. Restart Steam to load CloudRedirect.";
    } else if (m_alreadyDeployed) {
        m_statusMessage = "Files installed. Automatic loading could not be verified for this Steam launcher.";
    } else if (!m_headcrabInstalled) {
        m_statusMessage = "No compatible Headcrab Steam launcher found. Check how Steam is started.";
    } else if (m_soSourcePath.isEmpty()) {
        m_statusMessage = "cloud_redirect.so not found. Installation may be corrupted.";
    } else {
        m_statusMessage = "Ready to deploy.";
    }

    emit checkCompleted();
    emit statusMessageChanged();
}

bool Deployer::installBundledFiles()
{
    if (m_soSourcePath.isEmpty()) {
        m_statusMessage = "Cannot install: cloud_redirect.so not found. Installation may be corrupted.";
        return false;
    }

    if (!NativeBinary::compatible(m_soSourcePath, xdgDataHome() + "/SLSsteam/SLSsteam.so") ||
        !NativeBinary::compatible(m_cliSourcePath, m_soSourcePath)) {
        m_statusMessage = "Cannot install: the bundled library and CLI must match the installed SLSsteam architecture.";
        return false;
    }

    const auto permissions = QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner |
        QFileDevice::ReadGroup | QFileDevice::ExeGroup | QFileDevice::ReadOther | QFileDevice::ExeOther;
    QSaveFile cli(m_cliDeployPath), library(m_soDeployPath), previousCli(m_cliDeployPath);
    const QFileInfo oldCli(m_cliDeployPath);
    const bool hadCli = oldCli.exists();
    if (!QDir().mkpath(crDataDir()) ||
        !stageNativeBinary(m_cliSourcePath, cli, permissions) ||
        !stageNativeBinary(m_soSourcePath, library, permissions) ||
        (hadCli && !stageNativeBinary(m_cliDeployPath, previousCli, oldCli.permissions())) ||
        !cli.commit()) {
        m_statusMessage = "Failed to install the native files. Retry after checking directory permissions.";
        return false;
    }
    if (!library.commit()) {
        const bool restored = hadCli ? previousCli.commit() : QFile::remove(m_cliDeployPath);
        checkPrerequisites();
        m_statusMessage = restored
            ? "Could not replace the library. The previous CLI was restored."
            : "The library and CLI update is incomplete. Check directory permissions and retry.";
        return false;
    }

    m_alreadyDeployed = true;
    m_installedFiles = true;
    m_updateAvailable = false;
    m_deployedVersion = m_bundledVersion;
    return true;
}

bool Deployer::deploy()
{
    if (!m_slssteamInstalled) {
        m_statusMessage = "Cannot deploy: SLSsteam is not installed.";
        emit statusMessageChanged();
        emit deployCompleted(false);
        return false;
    }

    if (!m_headcrabInstalled) {
        m_statusMessage = "Failed to deploy. Did you run h3adcr-b first?";
        emit statusMessageChanged();
        emit deployCompleted(false);
        return false;
    }

    if (!installBundledFiles()) {
        emit statusMessageChanged();
        emit deployCompleted(false);
        return false;
    }

    QString configDir = crConfigDir();
    QDir().mkpath(configDir);

    const bool configured = configureLauncher();
    emit statusMessageChanged();
    emit checkCompleted();
    emit deployCompleted(configured);
    return configured;
}

bool Deployer::update()
{
    if (!installBundledFiles()) {
        emit statusMessageChanged();
        return false;
    }

    const bool configured = configureLauncher();
    emit statusMessageChanged();
    emit checkCompleted();
    return configured;
}

bool Deployer::configureLauncher()
{
    const auto state = SteamLauncher::inspect(m_launcherPath, m_soDeployPath);
    if (state == SteamLauncher::State::Unsupported) {
        m_launcherConfigured = false;
        m_launcherRepairAvailable = false;
        m_statusMessage = "Files installed. Automatic loading could not be verified for this Steam launcher.";
        return true;
    }
    m_launcherConfigured = SteamLauncher::repair(m_launcherPath, m_soDeployPath);
    m_launcherRepairAvailable = !m_launcherConfigured;
    m_statusMessage = m_launcherConfigured
        ? "Steam launcher configured. Restart Steam to load CloudRedirect."
        : "Files installed, but the Steam launcher could not be updated. Check its directory and retry.";
    return m_launcherConfigured;
}

bool Deployer::repairLauncher()
{
    checkPrerequisites();
    if (!m_launcherRepairAvailable)
        return false;
    const bool ok = configureLauncher();
    emit statusMessageChanged();
    emit checkCompleted();
    return ok;
}

bool Deployer::undeploy()
{
    if (!SteamLauncher::remove(m_launcherPath, m_soDeployPath)) {
        m_statusMessage = "The managed Steam launcher change could not be removed.";
        emit statusMessageChanged();
        return false;
    }
    if ((QFile::exists(m_soDeployPath) && !QFile::remove(m_soDeployPath)) ||
        (QFile::exists(m_cliDeployPath) && !QFile::remove(m_cliDeployPath))) {
        checkPrerequisites();
        m_statusMessage = "Could not remove all CloudRedirect files. Check directory permissions and retry.";
        emit statusMessageChanged();
        return false;
    }

    m_launcherConfigured = false;
    m_launcherRepairAvailable = false;
    m_alreadyDeployed = false;
    m_installedFiles = false;
    m_updateAvailable = false;
    m_deployedVersion.clear();
    m_statusMessage = "CloudRedirect removed. Restart Steam to deactivate.";
    emit statusMessageChanged();
    emit checkCompleted();
    return true;
}

bool Deployer::purgeAll()
{
    if (!undeploy())
        return false;

    QString configDir = crConfigDir();
    QDir configQDir(configDir);
    const bool configRemoved = !configQDir.exists() || configQDir.removeRecursively();

    QString dataDir = crDataDir();
    QDir dataQDir(dataDir);
    const bool dataRemoved = !dataQDir.exists() || dataQDir.removeRecursively();

    const bool removed = configRemoved && dataRemoved;
    m_statusMessage = removed ? "All local CloudRedirect data has been removed."
        : "Some local CloudRedirect files could not be removed. Check permissions and retry.";
    emit statusMessageChanged();
    emit checkCompleted();
    return removed;
}
