#include <QCoreApplication>
#include <QDebug>
#include <QJsonObject>
#include <QTimer>
#include <QObject>
#include <QPointer>
#include <QVector>
#include <cstdlib>
#include <QSharedPointer>
#include <functional>
#include <utility>
#include "core/utils/errorCodes.h"
using namespace amnezia;
namespace Vpn { enum ConnectionState { Error, Connected, Disconnecting, Disconnected }; }
QString errorString(ErrorCode) { return {}; }
class VpnProtocol : public QObject {
 Q_OBJECT
public:
 ErrorCode m_lastError=ErrorCode::NoError;
 void setLastError(ErrorCode);
 void setConnectionState(Vpn::ConnectionState s){emit connectionStateChanged(s);}
signals:
 void protocolError(amnezia::ErrorCode);
 void migrationNativeCleanup(const QString &, bool);
 void connectionStateChanged(Vpn::ConnectionState);
};
#include "actual_setter.inc"
class Worker : public QObject {
 Q_OBJECT
signals:
 void vpnProtocolError(amnezia::ErrorCode);
 void connectionStateChanged(Vpn::ConnectionState);
};
static void require(bool b){if(!b)std::abort();}
#ifdef Q_OS_WIN
// Keep the real callback owner and Qt connections. Fire the deadline synchronously.
struct StopWorker : Worker {
 enum class DockerContainer { WireGuard, Other };
 DockerContainer m_container = DockerContainer::WireGuard;
 QJsonObject m_vpnConfiguration{{"migrationConnectionNonce", "own"}};
 using State = Vpn::ConnectionState;
 quint64 m_connectionEpoch = 2;
 QString m_serverId = "test";
 State m_connectionState = Vpn::Disconnecting;
 QSharedPointer<VpnProtocol> m_vpnProtocol = QSharedPointer<VpnProtocol>::create();
 QPointer<QObject> context;
 std::function<void()> deadline, duringCleanup;
 struct QTimer {
  static void singleShot(int ms, QObject *owner, std::function<void()> callback) {
   auto *w = static_cast<StopWorker *>(owner->parent());
   require(ms == 9000 && !w->deadline);
   w->context = owner;
   w->deadline = std::move(callback);
  }
 };
 int refused = 0;
 void migrationTeardownReceipt(const QString &server, quint64 token, quint64 old, quint64 now, bool ok) {
  require(server == m_serverId && token == 41 && old == now && !ok);
  ++refused;
 }
 void retry(quint64 requestToken = 0) {
#include "actual_stop_guard.inc"
  ++m_connectionEpoch; // In production, only a new teardown advances the epoch.
 }
 void arm() {
#include "actual_disconnect.inc"
 }
 void setConnectionState(State state) {
  // onConnectionStateChanged can pump events before the state is published.
  auto nested = std::exchange(duringCleanup, {});
  if (nested) nested();
  m_connectionState = state;
  emit connectionStateChanged(state);
 }
};

static bool checkStopCompletion() {
 // A second request must not invalidate the first or turn an error into success.
 for (const auto state : {Vpn::Error, Vpn::Disconnecting, Vpn::Disconnected}) {
  StopWorker w;
  w.m_vpnProtocol.clear();
  w.m_connectionState = state;
  const auto epoch = w.m_connectionEpoch;
  w.retry();
  w.retry(41);
  const bool pending = state != Vpn::Disconnected;
  if (w.m_connectionEpoch != epoch + (pending ? 0 : 2) || w.refused != int(pending)) {
   qCritical() << "Unconfirmed WireGuard stop was not preserved" << int(state);
   return false;
  }
 }
 bool ok = true;
 enum Scenario { Native, Timeout, NativeError, NativeFirst, TimeoutFirst, NoReceipt, Denied, Foreign, NonWG, OldEpoch, OldServer, Replaced, WrongState };
 for (auto scenario : {Native, Timeout, NativeError, NativeFirst, TimeoutFirst, NoReceipt, Denied, Foreign, NonWG, OldEpoch, OldServer, Replaced, WrongState}) {
  StopWorker w;
  QString events;
  QObject::connect(&w, &Worker::vpnProtocolError, &w, [&](ErrorCode e) {
   require(e == ErrorCode::NativeTunnelCleanupUnconfirmed);
   events += '!';
  });
  QObject::connect(&w, &Worker::connectionStateChanged, &w, [&](Vpn::ConnectionState s) {
   events += s == Vpn::Disconnected ? 'D' : 'E';
  });
  if (scenario == NonWG) w.m_container = StopWorker::DockerContainer::Other;
  w.arm();
  QPointer<VpnProtocol> retiring = w.m_vpnProtocol.data();
  w.m_vpnProtocol.clear();
  require(retiring && w.context && w.deadline);
  const auto native = [&] {
   if (scenario != NoReceipt && scenario != NonWG)
    emit retiring->migrationNativeCleanup(scenario == Foreign ? "other" : "own", scenario != Denied);
   retiring->setConnectionState(Vpn::Disconnected);
  };
  retiring->setConnectionState(Vpn::Disconnecting); // nonterminal
  if (scenario == NativeFirst) w.duringCleanup = w.deadline;
  if (scenario == TimeoutFirst) w.duringCleanup = native;
  if (scenario == OldEpoch) ++w.m_connectionEpoch;
  if (scenario == OldServer) w.m_serverId = "other";
  if (scenario == Replaced) w.m_vpnProtocol = QSharedPointer<VpnProtocol>::create();
  if (scenario == WrongState) w.m_connectionState = Vpn::Connected;
  if (scenario == Timeout || scenario == TimeoutFirst) w.deadline();
  else if (scenario == NativeError) retiring->setConnectionState(Vpn::Error);
  else if (scenario == Denied) emit retiring->migrationNativeCleanup("own", false);
  else native();
  if (scenario >= OldEpoch) w.deadline();
  const QString expected = scenario >= OldEpoch ? "" : scenario == NativeError ? "E"
                         : scenario == Timeout || scenario == TimeoutFirst || scenario == Denied
                           || scenario == NoReceipt || scenario == Foreign ? "!E" : "D";
  if (events != expected) {
   qCritical() << "Disconnect scenario" << int(scenario) << "expected" << expected << "got" << events;
   ok = false;
  }
  QCoreApplication::sendPostedEvents(w.context, QEvent::DeferredDelete);
  require(!w.context && !retiring);
 }
 return ok;
}
#endif
int main(int argc,char**argv){
 QCoreApplication app(argc,argv);
 qRegisterMetaType<amnezia::ErrorCode>();
 qRegisterMetaType<Vpn::ConnectionState>();
 VpnProtocol protocol;Worker worker;QObject controller;
 ErrorCode cached=ErrorCode::NoError;QVector<ErrorCode> shown;QVector<int> order;
 // Production forwarding and queued-controller topology: cache error before UI Error.
 QObject::connect(&protocol,&VpnProtocol::protocolError,&worker,[&](ErrorCode e){emit worker.vpnProtocolError(e);});
 QObject::connect(&protocol,&VpnProtocol::connectionStateChanged,&worker,[&](Vpn::ConnectionState s){emit worker.connectionStateChanged(s);});
 QObject::connect(&worker,&Worker::vpnProtocolError,&controller,[&](ErrorCode e){cached=e;order.append(1);},Qt::QueuedConnection);
 QObject::connect(&worker,&Worker::connectionStateChanged,&controller,[&](Vpn::ConnectionState){shown.append(cached);order.append(2);},Qt::QueuedConnection);
 const auto drain=[&](){QCoreApplication::sendPostedEvents(nullptr,QEvent::MetaCall);};
 protocol.setLastError(ErrorCode::AmneziaServiceConnectionFailed);
 require(shown.isEmpty());drain();
 require(shown==QVector<ErrorCode>{ErrorCode::AmneziaServiceConnectionFailed});require(order==QVector<int>{1,2});
 protocol.setLastError(ErrorCode::NoError);drain();require(shown.size()==1);require(protocol.m_lastError==ErrorCode::NoError);
 cached=ErrorCode::NoError;order.clear();
 protocol.setLastError(ErrorCode::InternalError);drain();
 require(shown.size()==2&&shown.last()==ErrorCode::InternalError);require(order==QVector<int>{1,2});
 QPointer<VpnProtocol> dying=new VpnProtocol;int dyingStates=0;
 QObject::connect(dying.data(),&VpnProtocol::connectionStateChanged,&controller,[&](Vpn::ConnectionState){++dyingStates;});
 QObject::connect(dying.data(),&VpnProtocol::protocolError,&controller,[&](ErrorCode){delete dying.data();});
 dying.data()->setLastError(ErrorCode::InternalError);
 require(!dying&&dyingStates==0);
 QPointer<VpnProtocol> stateDying=new VpnProtocol;
 QObject::connect(stateDying.data(),&VpnProtocol::connectionStateChanged,&controller,[&](Vpn::ConnectionState){delete stateDying.data();});
 stateDying.data()->setLastError(ErrorCode::InternalError);
 require(!stateDying);
#ifdef Q_OS_WIN
 if (!checkStopCompletion()) return 1;
 qInfo()<<"PASS: Windows disconnect completion, nested deadline and native reply, stale owners";
#endif
 qInfo()<<"PASS: actual setter, typed real Qt queued forwarding, nonzero cache before Error, reset does not notify, second code preserved";
}
#include "test.moc"
