"""Apply the device-presence hooks to an unmodified shadowsocks-rust v1.25.0 tree."""

import sys
from pathlib import Path


root = Path(sys.argv[1])
core = root / 'crates/shadowsocks/src/relay/tcprelay'
server = root / 'crates/shadowsocks-service/src/server'
updates = {}


def replace(path, before, after, count=1):
    source = updates.get(path, path.read_text())
    if source.count(before) != count:
        raise SystemExit(f'Unexpected v1.25.0 source at {path.name}: {before[:70]}')
    updates[path] = source.replace(before, after)


reader = core / 'aead_2022.rs'
replace(reader, 'config::{ServerUserManager, method_support_eih}', 'config::{ServerUser, ServerUserManager, method_support_eih}')
replace(reader, 'user_key: Option<Bytes>', 'authenticated_user: Option<Arc<ServerUser>>')
replace(reader, 'user_key: None', 'authenticated_user: None', count=2)
replace(reader, 'user_manager.get_user_by_hash(user_hash)', 'user_manager.clone_user_by_hash(user_hash)')
replace(
    reader,
    'trace!("{:?} chosen by EIH", user);\n'
    '                            self.user_key = Some(Bytes::copy_from_slice(user.key()));\n'
    '                            TcpCipher::new(self.method, user.key(), salt)',
    'let cipher = TcpCipher::new(self.method, user.key(), salt);\n'
    '                            self.authenticated_user = Some(user);\n'
    '                            cipher',
)
replace(
    reader,
    'self.user_key.as_deref()\n    }',
    'self.authenticated_user.as_deref().map(ServerUser::key)\n    }\n'
    '\n    pub(crate) fn user_name(&self) -> Option<&str> {\n'
    '        self.authenticated_user.as_deref().map(ServerUser::name)\n'
    '    }',
)

crypto = core / 'crypto_io.rs'
replace(
    crypto,
    '    /// Get authenticated user key (AEAD2022)\n    pub fn user_key',
    '    #[cfg(feature = "aead-cipher-2022")]\n'
    '    fn user_name(&self) -> Option<&str> {\n'
    '        match self {\n'
    '            Self::Aead2022(reader) => reader.user_name(),\n'
    '            _ => None,\n'
    '        }\n'
    '    }\n\n'
    '    /// Get authenticated user key (AEAD2022)\n    pub fn user_key',
)
replace(
    crypto,
    '        self.dec.user_key()\n    }',
    '        self.dec.user_key()\n    }\n\n'
    '    #[cfg(feature = "aead-cipher-2022")]\n'
    '    pub(crate) fn user_name(&self) -> Option<&str> {\n'
    '        self.dec.user_name()\n'
    '    }',
)
replace(
    core / 'proxy_stream/server.rs',
    '    /// Get reference of the internal stream',
    '    /// Name of the user after a successful AEAD 2022 handshake.\n'
    '    pub fn authenticated_user_name(&self) -> Option<&str> {\n'
    '        #[cfg(feature = "aead-cipher-2022")]\n'
    '        if self.has_handshaked {\n'
    '            return self.stream.user_name();\n'
    '        }\n'
    '        None\n'
    '    }\n\n'
    '    /// Get reference of the internal stream',
)

replace(server / 'mod.rs', 'mod tcprelay;', 'mod presence;\nmod tcprelay;')
replace(server / 'mod.rs', '    trace!("{:?}", config);', '    presence::start();\n    trace!("{:?}", config);')

tcp = server / 'tcprelay.rs'
replace(tcp, '                method: self.svr_cfg.method(),', '                method: self.svr_cfg.method(),\n                port: self.svr_cfg.addr().port(),')
replace(tcp, '    method: CipherKind,\n    peer_addr', '    method: CipherKind,\n    port: u16,\n    peer_addr')
replace(
    tcp,
    '        match copy_encrypted_bidirectional(self.method, &mut self.stream, &mut remote_stream).await {',
    '        let _presence = super::presence::TcpPresence::begin(self.port, self.stream.authenticated_user_name());\n'
    '        match copy_encrypted_bidirectional(self.method, &mut self.stream, &mut remote_stream).await {',
)
replace(
    tcp,
    '            Ok((rn, wn)) => {\n',
    '            Ok((rn, wn)) => {\n'
    '                super::presence::record_usage(rn, wn);\n',
)

udp = server / 'udprelay.rs'
replace(
    udp,
    '                err\n            );\n        }\n    }\n\n    async fn dispatch_received_outbound_packet',
    '                err\n            );\n'
    '        } else if let Ok(local) = self.inbound.get_ref().local_addr() {\n'
    '            let user = control.as_ref().and_then(|info| info.user.as_deref()).map(ServerUser::name);\n'
    '            super::presence::record_udp(local.port(), user, data.len() as u64, 0);\n'
    '        }\n    }\n\n    async fn dispatch_received_outbound_packet',
)
replace(
    udp,
    '    async fn send_received_respond_packet(&mut self, mut addr: Address, data: &[u8]) {\n'
    '        trace!("udp relay {} <- {} received {} bytes", self.peer_addr, addr, data.len());\n',
    '    async fn send_received_respond_packet(&mut self, mut addr: Address, data: &[u8]) {\n'
    '        trace!("udp relay {} <- {} received {} bytes", self.peer_addr, addr, data.len());\n'
    '        if let Ok(local) = self.inbound.get_ref().local_addr() {\n'
    '            let user = self.client_session.as_ref()\n'
    '                .and_then(|session| session.client_user.as_deref())\n'
    '                .map(ServerUser::name);\n'
    '            super::presence::record_udp(local.port(), user, 0, data.len() as u64);\n'
    '        }\n',
)

updates[server / 'presence.rs'] = Path(__file__).with_name('proxy-presence.rs').read_text()
for path, source in updates.items():
    path.write_text(source)
