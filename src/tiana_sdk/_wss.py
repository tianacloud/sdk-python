"""Binary HTTP/1.1 transport. The inner TLS stream still owns all CONNECT data."""
import asyncio
import socket

from websockets.asyncio.client import connect
from websockets.exceptions import WebSocketException

from .errors import ConnectError

PATH = "/v1/tunnel"
PROTOCOL = "tiana-tunnel-v1"
CHUNK = 32768


class _Upgrade(connect):
    def process_redirect(self, exc):
        return exc


async def open_wss(client):
    host, port = client._address
    try:
        context = client._make_tls("http/1.1")
        ws = await _Upgrade(
            f"wss://{client.endpoint}{PATH}", host=host, port=port,
            server_hostname=client.endpoint, ssl=context, proxy=None,
            subprotocols=[PROTOCOL], ping_interval=None, compression=None,
            max_size=CHUNK, max_queue=4, open_timeout=None, close_timeout=1,
        )
    except (WebSocketException, OSError, ValueError):
        raise ConnectError("WSS_HANDSHAKE_FAILED", "tls") from None
    if ws.subprotocol != PROTOCOL:
        ws.transport.abort()
        raise ConnectError("WSS_SUBPROTOCOL_MISMATCH", "tls")

    # asyncio.start_tls needs a socket transport. Both ends stay in this process.
    local, peer = socket.socketpair()
    peer.setblocking(False)
    try:
        reader, writer = await asyncio.open_connection(sock=local)
    except BaseException:
        local.close()
        peer.close()
        ws.transport.abort()
        raise
    return reader, writer, asyncio.create_task(_pump(peer, ws))


async def _pump(peer, ws):
    loop = asyncio.get_running_loop()

    async def send():
        while data := await loop.sock_recv(peer, CHUNK):
            await ws.send(data)

    async def receive():
        async for message in ws:
            if not isinstance(message, bytes):
                break
            await loop.sock_sendall(peer, message)

    tasks = [asyncio.create_task(send()), asyncio.create_task(receive())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        peer.close()
        ws.transport.abort()
        await asyncio.gather(*tasks, return_exceptions=True)
