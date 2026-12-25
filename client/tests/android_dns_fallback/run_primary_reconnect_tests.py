"""Actual DNS wrapper reconnect/StateFlow regression; standalone JVM only, no APK/device."""
from pathlib import Path
import argparse, hashlib, json, os, subprocess
p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--source',type=Path);a=p.parse_args()
root=Path(__file__).resolve().parents[3];source=a.source or root/'client/android/src/org/amnezia/vpn/DnsFallbackProtocol.kt';text=source.read_text(encoding='utf8');a.output.mkdir(parents=True,exist_ok=True)
def body(marker):
 start=text.index(marker);start=text.index('{',start);end=start+1;depth=1
 while depth:depth+=(text[end]=='{')-(text[end]=='}');end+=1
 return text[start+1:end-1]
reconnect=body('override fun reconnectVpn(')
if 'private fun observePrimary(' in text:
 relay=text[text.index('    private fun detachPrimaryLocked('):text.index('    override fun internalInit()')]
 watch="""workers=scope;observePrimary(scope,ticket,primaryGeneration,ProtocolState.CONNECTING)
 return requireNotNull(primaryObserver)"""
else:
 relay=''
 watch='return scope.launch(start=CoroutineStart.UNDISPATCHED){val ownedTicket=1L;'+text[text.index('primaryState.collect { current ->'):text.index('        }\n        monitor = scope.launch')].strip()+'}'
retire=text[text.index('if (!dnsStarted) ',text.index('stage = "publish_replacement"')):text.index('nativeReplacementStarted = true',text.index('stage = "publish_replacement"'))]
fixture=r"""
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import org.amnezia.vpn.protocol.ProtocolState
class VpnStartException(s:String):Exception(s)
class VpnService {class Builder}
class Policy {var live=true;fun current(ticket:Long)=live}
class Primary(val observed:MutableStateFlow<ProtocolState>) {
 var calls=0;var fail=false;var deferred=false;var hook:(()->Unit)?=null
 fun reconnectVpn(builder:VpnService.Builder,protect:(Int)->Boolean){calls++;if(fail)throw IllegalStateException("controlled failure");hook?.invoke();if(!deferred)observed.value=ProtocolState.CONNECTED}
}
class Fixture {
 val primaryState=MutableStateFlow(ProtocolState.CONNECTED);val state=MutableStateFlow(ProtocolState.CONNECTING)
 val primary=Primary(primaryState);val policy=Policy();val ticket=1L;var primaryRetired=false;var dnsStarted=false;var reason="primary"
 private val lifecycle=Any()
 private var workers:CoroutineScope?=null
 private var primaryReconnectInFlight=false
 private var primaryGeneration=0L
 private var primaryObserver:Job?=null
 @@RELAY@@
 fun retire() {
  val ownedTicket=ticket
  @@RETIRE@@
 }
 fun busy()=primaryReconnectInFlight
 fun lockHeld()=Thread.holdsLock(lifecycle)
 fun watch(scope:CoroutineScope):Job { @@WATCH@@ }
 fun reconnectVpn(vpnBuilder:VpnService.Builder,protect:(Int)->Boolean){@@RECONNECT@@}
}
fun main()=runBlocking {
 var checks=0
 fun expect(ok:Boolean,label:String){checks++;check(ok){label}}
 val scope=CoroutineScope(SupervisorJob()+Dispatchers.Unconfined)
 val healthy=Fixture();val h=healthy.watch(scope)
 healthy.state.value=ProtocolState.RECONNECTING // actual service's pre-delegate transition
 healthy.reconnectVpn(VpnService.Builder()){true};yield()
 expect(healthy.primary.calls==1,"primary reconnect invoked exactly once")
 expect(healthy.state.value==ProtocolState.CONNECTED,"fresh primary CONNECTED after reconnect must propagate through wrapper")
 val queuedScope=CoroutineScope(coroutineContext+SupervisorJob())
 val queued=Fixture();val q=queued.watch(queuedScope)
 queued.state.value=ProtocolState.RECONNECTING;queued.reconnectVpn(VpnService.Builder()){true};yield()
 expect(queued.state.value==ProtocolState.CONNECTED,"fast backend completion cannot be lost to StateFlow conflation")
 q.cancel();queuedScope.cancel()
 val delayed=Fixture();val d=delayed.watch(scope);delayed.primary.deferred=true
 delayed.state.value=ProtocolState.RECONNECTING;delayed.reconnectVpn(VpnService.Builder()){true};yield()
 expect(delayed.state.value==ProtocolState.RECONNECTING,"no CONNECTED without backend completion")
 delayed.primaryState.value=ProtocolState.CONNECTED;yield()
 expect(delayed.state.value==ProtocolState.CONNECTED,"deferred actual backend completion restores wrapper")
 val failure=Fixture();val f=failure.watch(scope);failure.primary.fail=true
 failure.state.value=ProtocolState.RECONNECTING
 expect(runCatching{failure.reconnectVpn(VpnService.Builder()){true}}.isFailure,"reconnect failure remains visible")
 yield();expect(failure.state.value==ProtocolState.RECONNECTING,"failed reconnect must never assert healthy")
 val dns=Fixture();val n=dns.watch(scope);dns.dnsStarted=true;dns.state.value=ProtocolState.RECONNECTING
 dns.reconnectVpn(VpnService.Builder()){true}
 expect(dns.primary.calls==0&&dns.reason=="dns_network_change"&&dns.state.value==ProtocolState.RECONNECTING,"effective DNS branch unchanged")
 val stale=Fixture();val s=stale.watch(scope);stale.policy.live=false;stale.primary.deferred=true
 stale.state.value=ProtocolState.RECONNECTING;stale.reconnectVpn(VpnService.Builder()){true};stale.primaryState.value=ProtocolState.CONNECTED;yield()
 expect(stale.state.value==ProtocolState.RECONNECTING,"retired generation cannot publish connected")
 for(retireGeneration in listOf(true,false)) {
  val retired=Fixture();val j=retired.watch(scope)
  retired.primary.hook={if(retireGeneration)retired.policy.live=false else retired.primaryRetired=true}
  retired.state.value=ProtocolState.RECONNECTING;retired.reconnectVpn(VpnService.Builder()){true};yield()
  expect(retired.state.value==ProtocolState.RECONNECTING,"owner retired during native delegate cannot publish connected")
  j.cancel()
 }
 // Complete after reconnect returns but before the previous collector can resume.
 val paused=CoroutineScope(coroutineContext+SupervisorJob())
 val late=Fixture();val first=late.watch(paused);late.primary.deferred=true
 expect(late.state.value==ProtocolState.CONNECTED,"initial primary replay")
 repeat(3) {
  late.state.value=ProtocolState.RECONNECTING
  late.reconnectVpn(VpnService.Builder()){true}
  expect(late.state.value==ProtocolState.RECONNECTING,"must still await handshake")
  late.primaryState.value=ProtocolState.CONNECTED;yield()
  expect(late.state.value==ProtocolState.CONNECTED,"completion between reread and collector resume lost")
  expect(!first.isActive&&paused.coroutineContext[Job]!!.children.count{it.isActive}==1,"one active primary observer")
 }
 late.state.value=ProtocolState.RECONNECTING;late.reconnectVpn(VpnService.Builder()){true}
 late.primaryState.value=ProtocolState.UNKNOWN;yield()
 expect(late.state.value==ProtocolState.UNKNOWN,"unreadable handshake is not healthy")
 late.primaryState.value=ProtocolState.CONNECTED;yield()
 expect(late.state.value==ProtocolState.CONNECTED,"fresh completion after retry")
 for(terminal in listOf(ProtocolState.DISCONNECTING,ProtocolState.DISCONNECTED,ProtocolState.UNKNOWN)){
  val stopped=Fixture();stopped.watch(paused);stopped.primary.deferred=true
  stopped.state.value=ProtocolState.RECONNECTING;stopped.reconnectVpn(VpnService.Builder()){true}
  stopped.state.value=terminal;stopped.primaryState.value=ProtocolState.CONNECTED;yield()
  expect(stopped.state.value==terminal,"queued positive overwrote service $terminal")
  val immediate=Fixture();immediate.watch(paused);immediate.state.value=ProtocolState.RECONNECTING
  immediate.primary.hook={ immediate.state.value=terminal }
  immediate.reconnectVpn(VpnService.Builder()){true};yield()
  expect(immediate.state.value==terminal,"fast positive overwrote service $terminal")
 }
 val changed=Fixture();changed.watch(paused);changed.primary.deferred=true
 changed.state.value=ProtocolState.RECONNECTING;changed.reconnectVpn(VpnService.Builder()){true}
 changed.primaryState.value=ProtocolState.CONNECTED;changed.primaryRetired=true;yield()
 expect(changed.state.value==ProtocolState.RECONNECTING,"pending primary cannot overtake DNS retirement")
 val cancelled=Fixture();cancelled.watch(paused);cancelled.primary.deferred=true
 cancelled.state.value=ProtocolState.RECONNECTING;cancelled.reconnectVpn(VpnService.Builder()){true}
 cancelled.primaryState.value=ProtocolState.CONNECTED;paused.cancel();yield()
 expect(cancelled.state.value==ProtocolState.RECONNECTING,"cancelled scope cannot publish")
 val competing=Fixture();competing.watch(scope);competing.state.value=ProtocolState.RECONNECTING
 competing.primary.hook={
  expect(!competing.lockHeld(),"no native call under lifecycle")
  val error=runCatching { competing.retire() }.exceptionOrNull()
  expect(error is VpnStartException&&error.message=="primary_reconnect_pending"&&!competing.primaryRetired,"retirement crossed pending primary reconnect")
  competing.reconnectVpn(VpnService.Builder()){true}
 }
 competing.reconnectVpn(VpnService.Builder()){true}
 expect(!competing.busy()&&competing.primary.calls==1,"one admission, released on completion")
 competing.retire()
 competing.state.value=ProtocolState.RECONNECTING
 competing.reconnectVpn(VpnService.Builder()){true}
 expect(competing.primaryRetired&&competing.primary.calls==1,"retired primary cannot reopen")
 for(cancel in listOf(false,true)){
  val broken=Fixture();broken.watch(scope);broken.state.value=ProtocolState.RECONNECTING
  broken.primary.hook={if(cancel)throw CancellationException("test") else error("test")}
  val err=runCatching{broken.reconnectVpn(VpnService.Builder()){true}}.exceptionOrNull()
  expect(err!=null&&((err is CancellationException)==cancel)&&!broken.busy(),"exception or cancellation releases admission")
  broken.retire()
  expect(broken.primaryRetired,"subsequent handover admitted")
 }
 listOf(h,d,f,n,s).forEach{it.cancel()};scope.cancel()
 println("actual-primary-reconnect checks=$checks PASS")
}
""".replace('@@RETIRE@@',retire).replace('@@RELAY@@',relay).replace('@@WATCH@@',watch).replace('@@RECONNECT@@',reconnect)
(a.output/'PrimaryReconnect.kt').write_text(fixture,encoding='utf8')
cache=Path.home()/'.gradle/caches/modules-2/files-2.1'
def jar(group,name,version):
 hits=list((cache/group/name/version).glob('*/*.jar'));assert len(hits)==1,(group,name,version);return hits[0]
stdlib=jar('org.jetbrains.kotlin','kotlin-stdlib','2.1.0');annotations=jar('org.jetbrains','annotations','13.0');coroutines=jar('org.jetbrains.kotlinx','kotlinx-coroutines-core-jvm','1.8.1')
compiler=[jar('org.jetbrains.kotlin','kotlin-compiler-embeddable','2.1.0'),stdlib,jar('org.jetbrains.kotlin','kotlin-script-runtime','2.1.0'),jar('org.jetbrains.kotlin','kotlin-reflect','1.6.10'),jar('org.jetbrains.intellij.deps','trove4j','1.0.20200330'),annotations,coroutines]
cp=os.pathsep.join(map(str,[stdlib,annotations,coroutines]));java=Path.home()/'devtools/jdk-17/bin/java.exe';target=a.output/'primary-reconnect.jar'
cmd=[str(java),'-Xmx384m','-cp',os.pathsep.join(map(str,compiler)),'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler','-no-stdlib','-no-reflect','-classpath',cp,'-d',str(target),str(root/'client/android/protocolApi/src/main/kotlin/ProtocolState.kt'),str(a.output/'PrimaryReconnect.kt')]
with (a.output/'compile.log').open('w',encoding='utf8') as log:c=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,timeout=60)
if c.returncode:print((a.output/'compile.log').read_text());raise SystemExit(c.returncode)
with (a.output/'test.log').open('w',encoding='utf8') as log:t=subprocess.run([str(java),'-Xmx128m','-cp',str(target)+os.pathsep+cp,'PrimaryReconnectKt'],stdout=log,stderr=subprocess.STDOUT,timeout=15)
(a.output/'receipt.json').write_text(json.dumps({'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),'compile_exit':c.returncode,'test_exit':t.returncode,'actual_reconnect_and_collector_extracted':True},indent=2)+'\n');print((a.output/'test.log').read_text());raise SystemExit(t.returncode)
