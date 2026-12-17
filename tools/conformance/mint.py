# Signs in with the token in argv[2], sends the command in argv[3] in general,
# and prints the first token with the prefix in argv[4] that comes back: an
# invite token from /invite-token, or a bot's from /invite-bot.
import asyncio
import json
import re
import sys

import websockets


async def main(url: str, token: str, command: str, prefix: str) -> None:
    async with websockets.connect(url) as ws:
        await ws.recv()
        await ws.send(json.dumps({"method": "auth", "id": "a", "params": {"scheme": "token", "token": token}}))
        while (frame := json.loads(await ws.recv())).get("id") != "a":
            pass
        if "error" in frame:
            sys.exit(f"sign-in: {frame['error']}")
        body = {"text": command}
        await ws.send(json.dumps({"method": "command", "id": "c", "params": {"room_id": "general", "body": body}}))
        while True:
            frame = json.loads(await ws.recv())
            if found := re.search(re.escape(prefix) + r"[A-Za-z0-9_-]+", json.dumps(frame)):
                print(found.group(0))
                return
            if frame.get("id") == "c":
                sys.exit(f"{command}: {frame}")


asyncio.run(main(*sys.argv[1:5]))
