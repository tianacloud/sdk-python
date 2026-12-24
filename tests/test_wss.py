import json
import unittest
from pathlib import Path

from tiana_sdk import _wss
from tiana_sdk.client import _connect_blocked


class NativeTransport(unittest.TestCase):
    def test_envoy_route_miss(self):
        fields = [(b":status", b"404"), (b"server", b"envoy")]
        self.assertTrue(_connect_blocked(fields, True))
        self.assertTrue(_connect_blocked(fields + [(b"date", b"Thu, 24 Dec 2026 13:38:01 GMT")], True))
        self.assertFalse(_connect_blocked(fields, False))
        self.assertFalse(_connect_blocked(fields[:1], True))
        for key in [b"server", b"tiana-request-id", b"tiana-error-code", b"content-type"]:
            self.assertFalse(_connect_blocked(fields + [(key, b"")], True))

    def test_contract(self):
        contract = json.loads(Path(__file__).with_name("native-tunnel.json").read_text())
        self.assertEqual(contract["path"], _wss.PATH)
        self.assertEqual(contract["subprotocol"], _wss.PROTOCOL)
        self.assertEqual(contract["max_message_bytes"], _wss.CHUNK)
        self.assertEqual(contract["message_type"], "binary")
        self.assertEqual(contract["inner_alpn"], "h2")


class MissingAlpn(unittest.IsolatedAsyncioTestCase):
    async def test_upgrade_and_half_close(self):
        import asyncio
        import ssl
        from websockets.asyncio.server import serve
        from tiana_sdk import Client
        from .peer import Peer, ENDPOINT, FIXTURES, TOKEN

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(FIXTURES / "gateway.pem", FIXTURES / "gateway-key.pem")
        upgrades = []

        async def upgrade(ws):
            upgrades.append(ws.request)
            reader, writer = await asyncio.open_connection(*peer.address)

            async def send():
                while chunk := await reader.read(_wss.CHUNK):
                    await ws.send(chunk)

            task = asyncio.create_task(send())
            try:
                async for b in ws:
                    writer.write(b)
                    await writer.drain()
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                writer.close()
                await writer.wait_closed()

        async with asyncio.timeout(10), Peer() as peer, serve(
            upgrade, "127.0.0.1", 0, ssl=context, subprotocols=[_wss.PROTOCOL],
            max_size=_wss.CHUNK,
        ) as server:
            address = server.sockets[0].getsockname()[:2]
            async with Client(ENDPOINT, token=TOKEN, gateway_address=address,
                              ca_file=FIXTURES / "gateway.pem", use_system_roots=False) as client:
                async with await client.connect("echo") as tunnel:
                    self.assertEqual(tunnel.transport, "wss")
                    await tunnel.write(b"data")
                    await tunnel.write_eof()
                    self.assertEqual(await tunnel.read(), b"greetingdatatail")
            self.assertEqual(len(upgrades), 1)
            self.assertEqual(upgrades[0].path, _wss.PATH)
            self.assertNotIn("proxy-authorization", upgrades[0].headers)
            self.assertEqual(len(peer.requests), 1)
            self.assertEqual(peer.tls, [("TLSv1.3", "h2")])
