#include <QtCore>
#include "../../core/utils/managedRouteReconcileDiagnostic.h"
#include "../../core/utils/routeModes.h"
using namespace amnezia;

enum class DockerContainer { Awg, WireGuard, Other };
namespace ContainerUtils { bool isAwgContainer(DockerContainer c) { return c == DockerContainer::Awg; } }
namespace exclusionPolicy { enum Result { Unsupported, Updated, RolledBack, Uncertain, Rejected }; }
namespace Vpn { enum class ConnectionState { Connected }; }
namespace configKey { const QString dns1 = "dns1", dns2 = "dns2"; }
namespace NetworkUtilities { bool checkIPv4Format(const QString &) { return true; } }
namespace QRemoteObjectPendingCall { enum Error { NoError }; }
// The real QtRO call pumps events during a wait. Drive a deterministic
// monotonic clock and inject a state change at either event-loop boundary.
struct DispatchClock {
    static inline qint64 now = 0;
    qint64 begin = 0;
    void start() { begin = now; }
    qint64 elapsed() const { return now - begin; }
};
static std::function<void()> onWait, onInterface;
static void runOnce(std::function<void()> &action) {
    auto callback = std::exchange(action, {});
    if (callback) callback();
}
struct Reply {
    int value;
    bool ready;
    int delayMs = 0;
    bool messageError = false;
    bool waitForFinished(int ms) const {
        if (ms < 1) qFatal("Nonpositive IPC wait");
        DispatchClock::now += ready ? qMin<qint64>(ms, qMax<qint64>(0, delayMs - DispatchClock::now)) : ms;
        runOnce(onWait);
        return isFinished();
    }
    bool isFinished() const { return ready && DispatchClock::now >= delayMs; }
    int error() const { return !isFinished() || messageError ? 1 : QRemoteObjectPendingCall::NoError; }
    int returnValue() const {
        if (!isFinished() || error()) qFatal("Read without an acknowledged reply");
        return value;
    }
};
struct IpcInterfaceReplica {
    int replacements = 0, additions = 0;
    bool valid = true;
    bool isReplicaValid() const { return valid; }
    QStringList oldSet, newSet;
    Reply response {exclusionPolicy::Updated, true};
    Reply replaceManagedExclusions(QString nonce, QStringList oldRoutes, QStringList newRoutes) {
        if (nonce != "session") qFatal("Invalid nonce");
        ++replacements;
        oldSet = oldRoutes;
        newSet = newRoutes;
        return response;
    }
    Reply routeAddTrustedList(QString, QStringList routes) {
        ++additions;
        return {int(routes.size()), true};
    }
};
namespace IpcClient {
    auto ipc = QSharedPointer<IpcInterfaceReplica>::create();
    template<class F, class G> auto withInterface(F call, G) { runOnce(onInterface); return call(ipc); }
}
#include "../../core/utils/managedRoutePolicy.h"
struct Protocol { QString routeGateway() const { return "192.0.2.1"; } };
struct VpnConnection : QObject {
    enum class ManagedRouteUpdateResult { Updated, ReconnectRequired, ReconnectDeferred, RuntimeUncertain };
    DockerContainer m_container = DockerContainer::Awg;
    QSharedPointer<Protocol> m_vpnProtocol = QSharedPointer<Protocol>::create();
    Vpn::ConnectionState m_connectionState = Vpn::ConnectionState::Connected;
    QJsonObject m_vpnConfiguration {{"routeConnectionNonce", "session"}};
    QStringList m_authoritativeManagedRoutes;
    quint64 m_connectionEpoch = 1, m_authoritativeManagedRouteBaseRevision = 1;
    int m_managedSplitRouteResolveGeneration = 0, m_pendingClientSplitRouteLookups = 0;
    bool m_reconnectAfterClientRouteResolution = false;
    QTimer m_deferredManagedRouteReconnectTimer;
    QStringList serverRoutingRulesSyncHosts() const { return {}; }
    QStringList normalizedManagedRoutesForRuntime(RouteMode, const QStringList &routes,
            const QVariantMap &, const QStringList &, bool *ok) {
        return managedRoutePolicy::validatedManagedRoutes(routes, ok);
    }
    ManagedRouteUpdateResult updateManagedSplitTunnelRoutes(RouteMode, const QStringList &,
                                                           const QStringList &, const QVariantMap &);
};
#define QElapsedTimer DispatchClock
#include "update.inc"
#undef QElapsedTimer

QStringList routes(int count, int subnet) {
    QStringList result;
    for (int i = 0; i < count; ++i)
        result << QString("10.%1.%2.%3").arg(subnet).arg(i / 250).arg(1 + i % 250);
    return result;
}
int main() {
    using Result = VpnConnection::ManagedRouteUpdateResult;
    using IpcClient::ipc;
    VpnConnection worker;
    int failures = 0;
    qInstallMessageHandler([](QtMsgType type, const QMessageLogContext &, const QString &message) {
        if (type == QtCriticalMsg || type == QtFatalMsg || message.contains("managed-route IPC"))
            fprintf(stderr, "%s\n", qPrintable(message));
    });
    const auto check = [&](DockerContainer c, int removed, int added, Result expected,
                           int replaces, int adds, Reply response = {exclusionPolicy::Updated, true},
                           int shared = 0) {
        DispatchClock::now = 0;
        worker.m_container = c;
        *ipc = {};
        ipc->response = response;
        const auto oldSet = routes(removed + shared, 1);
        const auto newSet = oldSet.mid(removed) + routes(added, 2);
        worker.m_authoritativeManagedRoutes = oldSet;
        const auto actual = worker.updateManagedSplitTunnelRoutes(
                RouteMode::VpnAllExceptSites, oldSet, newSet, {});
        if (onWait || onInterface || actual != expected || ipc->replacements != replaces || ipc->additions != adds
            || (replaces && (ipc->oldSet != oldSet || ipc->newSet != newSet))) {
            qCritical() << "dispatch failed" << int(c) << removed << added
                        << int(actual) << ipc->replacements << ipc->additions;
            ++failures;
        }
    };
    for (auto c : {DockerContainer::Awg, DockerContainer::WireGuard}) {
        check(c, 128, 128, Result::Updated, 1, 0);
        check(c, 128, 129, Result::Updated, 1, 0);
        check(c, 4096, 4096, Result::Updated, 1, 0);
        check(c, 1262, 3540, Result::Updated, 1, 0, {exclusionPolicy::Updated, true, 7450});
        check(c, 1, 2, Result::RuntimeUncertain, 1, 0, {exclusionPolicy::Updated, true, 7450});
        if (DispatchClock::now != 5000) ++failures;
        // Preserve the shared 1260 rows when growing from 1262 to 3540.
        // A slow acknowledgement must not force a second mutation or a reconnect.
        for (int delay : {20024, 31000}) {
            check(c, 2, 2280, Result::Updated, 1, 0, {exclusionPolicy::Updated, true, delay}, 1260);
            if (DispatchClock::now != delay) ++failures;
        }
        check(c, 2, 2280, Result::RuntimeUncertain, 1, 0, {exclusionPolicy::Updated, true, 60001}, 1260);
        if (DispatchClock::now != 60000) ++failures;
        onWait = [&] { worker.m_vpnProtocol = QSharedPointer<Protocol>::create(); };
        check(c, 2, 2280, Result::RuntimeUncertain, 1, 0, {exclusionPolicy::Updated, true, 31000}, 1260);
        if (DispatchClock::now > 250) ++failures;
        check(c, 1, 257, Result::RuntimeUncertain, 1, 0, {exclusionPolicy::Updated, true, 500, true});
        onWait = [&] { ipc->valid = false; };
        check(c, 1, 3000, Result::RuntimeUncertain, 1, 0, {exclusionPolicy::Updated, false});
        if (DispatchClock::now > 250) ++failures;
        onWait = [&] { ++worker.m_connectionEpoch; };
        check(c, 1, 257, Result::RuntimeUncertain, 1, 0, {exclusionPolicy::Updated, true, 1});
        onWait = [&] { ++worker.m_authoritativeManagedRouteBaseRevision; };
        check(c, 1, 257, Result::RuntimeUncertain, 1, 0, {exclusionPolicy::Updated, true, 1});
        onInterface = [&] { ++worker.m_connectionEpoch; };
        check(c, 1, 257, Result::ReconnectRequired, 0, 0);
        onInterface = [&] { worker.m_vpnConfiguration.insert("routeConnectionNonce", "new"); };
        check(c, 1, 257, Result::ReconnectRequired, 0, 0);
        worker.m_vpnConfiguration.insert("routeConnectionNonce", "session");
        check(c, 0, 257, Result::ReconnectRequired, 1, 0, {exclusionPolicy::RolledBack, true});
        check(c, 0, 257, Result::RuntimeUncertain, 1, 0, {exclusionPolicy::Rejected, true});
        check(c, 0, 257, Result::RuntimeUncertain, 1, 0, {exclusionPolicy::Updated, false});
    }
    check(DockerContainer::Other, 0, 256, Result::Updated, 0, 1);
    check(DockerContainer::Other, 0, 257, Result::ReconnectRequired, 0, 0);
    check(DockerContainer::Other, 1, 1, Result::ReconnectRequired, 0, 0);
    check(DockerContainer::Awg, 4097, 1, Result::ReconnectRequired, 0, 0);
    check(DockerContainer::WireGuard, 1, 4097, Result::ReconnectRequired, 0, 0);
    worker.m_vpnConfiguration = {};
    check(DockerContainer::Awg, 128, 129, Result::ReconnectRequired, 0, 0);
    return failures ? 1 : 0;
}
