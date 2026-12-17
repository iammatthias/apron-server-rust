# Signs in as the admin with the token in argv[2] and prints the invite token
# of a new account made with /invite-token, for conform.py's --token.
import asyncio
import json
import re
import sys

import websockets


async def main(url: str, admin: str, user_id: str) -> None:
    async with websockets.connect(url) as ws:
        await ws.recv()
        await ws.send(json.dumps({"method": "auth", "id": "a", "params": {"scheme": "token", "token": admin}}))
        while (frame := json.loads(await ws.recv())).get("id") != "a":
            pass
        if "error" in frame:
            sys.exit(f"admin sign-in: {frame['error']}")
        body = {"text": f"/invite-token {user_id}"}
        await ws.send(json.dumps({"method": "command", "id": "c", "params": {"room_id": "general", "body": body}}))
        while True:
            frame = json.loads(await ws.recv())
            if token := re.search(r"apron_invite_[A-Za-z0-9_-]{43}", json.dumps(frame)):
                print(token.group(0))
                return
            if frame.get("id") == "c":
                sys.exit(f"/invite-token: {frame}")


asyncio.run(main(*sys.argv[1:4]))
