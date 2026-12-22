import pathlib,sys,re
root=pathlib.Path(sys.argv[1]);text=(root/'core/protocols/vpnProtocol.cpp').read_text()
setter=text.split('void VpnProtocol::setLastError(ErrorCode lastError)\n',1)[1].split('\nErrorCode VpnProtocol::lastError()',1)[0]
worker=(root/'vpnConnection.cpp').read_text()
assert not re.search(r'setConnectionState\(Vpn::ConnectionState::Error\);\s*emit vpnProtocolError',worker),'state must not overtake its actionable error'
assert 'if (!m_vpnProtocol) {\n        emit vpnProtocolError(ErrorCode::InternalError);' in worker
pathlib.Path(sys.argv[2]).write_text('void VpnProtocol::setLastError(ErrorCode lastError)\n'+setter)

assert 'invalid server id" << serverId;\n        emit vpnProtocolError(ErrorCode::InternalError);\n        setConnectionState(Vpn::ConnectionState::Error);' in worker
for match in re.finditer(r'if \(!m_vpnProtocol\) \{\n( +)setConnectionState\(Vpn::ConnectionState::Error\);',worker):
 raise AssertionError('factory-null must publish InternalError before Error')
assert 'if (isCurrentDisconnect()) {\n            emit vpnProtocolError(ErrorCode::NativeTunnelCleanupUnconfirmed);\n            setConnectionState(Vpn::ConnectionState::Error);' in worker

# Extract the desktop completion block verbatim, including the platform guards.
stop = worker.split('void VpnConnection::disconnectFromVpn()\n', 1)[1]
anchor = stop.index('const quint64 disconnectEpoch = m_connectionEpoch;')
start = stop.rindex('#ifdef AMNEZIA_DESKTOP\n', 0, anchor) + len('#ifdef AMNEZIA_DESKTOP\n')
end = stop.index('\n#endif\n\n#ifdef Q_OS_ANDROID', anchor)
pathlib.Path(sys.argv[2]).with_name('actual_disconnect.inc').write_text(stop[start:end] + '\n')
# Reuse the early guard that protects an in-flight disconnect and its epoch.
guard_start = stop.index('    const quint64 retiringEpoch = m_connectionEpoch;')
guard_end = stop.index('    clearManagedRouteReconnectSession();', guard_start)
pathlib.Path(sys.argv[2]).with_name('actual_stop_guard.inc').write_text(stop[guard_start:guard_end])
