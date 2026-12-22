/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef WIREGUARDUTILS_H
#define WIREGUARDUTILS_H

#ifndef _WINSOCKAPI_
#define _WINSOCKAPI_
#endif

#include <QCoreApplication>
#include <QHostAddress>
#include <QObject>
#include <QSet>
#include <QStringList>
#include <QJsonObject>

#include "interfaceconfig.h"
#include "exclusionpolicytransaction.h"

constexpr const char* WG_INTERFACE = "amn0";

class WireguardUtils : public QObject {
  Q_OBJECT

 public:
  class PeerStatus {
   public:
    PeerStatus(const QString& pubkey = QString()) { m_pubkey = pubkey; }
    QString m_pubkey;
    qint64 m_handshake = 0;
    qint64 m_rxBytes = 0;
    qint64 m_txBytes = 0;
    bool m_awg3Capable = false;
    QString m_headerProtectionKeyHash;
    QJsonObject m_parameterDigests;
  };

  explicit WireguardUtils(QObject* parent) : QObject(parent){};
  virtual ~WireguardUtils() = default;

  virtual bool interfaceExists() = 0;
  virtual QString interfaceName() { return WG_INTERFACE; }
  virtual bool addInterface(const InterfaceConfig& config) = 0;
  virtual bool deleteInterface() = 0;

  virtual bool updatePeer(const InterfaceConfig& config) = 0;
  virtual bool deletePeer(const InterfaceConfig& config) = 0;
  virtual QList<PeerStatus> getPeerStatus() = 0;

  virtual bool updateRoutePrefix(const IPAddress& prefix) = 0;
  virtual bool deleteRoutePrefix(const IPAddress& prefix) = 0;
  
  virtual bool addExclusionRoute(const IPAddress& prefix) = 0;
  virtual bool deleteExclusionRoute(const IPAddress& prefix) = 0;

  virtual amnezia::exclusionPolicy::Result replaceExclusionPolicy(
      const InterfaceConfig&, const InterfaceConfig&) {
    return amnezia::exclusionPolicy::Unsupported;
  }

  // Called only during teardown. Return exactly the keys safe to forget.
  virtual QSet<IPAddress> deleteExclusionRoutesOnShutdown(
      const QList<IPAddress>& routes) {
    QSet<IPAddress> confirmed;
    for (const auto& route : routes) {
      if (deleteExclusionRoute(route)) confirmed.insert(route);
    }
    return confirmed;
  }

  virtual bool excludeLocalNetworks(const QList<IPAddress>& addresses) = 0;
};

#endif  // WIREGUARDUTILS_H
