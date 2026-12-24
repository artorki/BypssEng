"""Loopback dashboard sharing the CLI engine, telemetry and shutdown path."""

import asyncio
import logging
import webbrowser

from aiohttp import web

import BypssEng as engine
import bypsseng.api_server as api
from bypsseng.core.logger import BroadcastLogHandler, redact


async def main():
    async with engine.application() as service:
        db = service.telemetry_db
        runner = web.AppRunner(await api.create_app(db), access_log=None)
        pending = set()

        def submit(coro):
            task = asyncio.create_task(coro)
            pending.add(task)
            task.add_done_callback(pending.discard)

        def log(message, level):
            import time

            message = redact(message)
            submit(db.insert_log(level, message))
            submit(
                api.broadcaster.broadcast(
                    "log", dict(ts=time.time(), level=level, msg=message)
                )
            )

        def report(*args):
            data = engine.generate_network_report(*args)
            submit(db.insert_network_event(data))
            submit(api.broadcaster.broadcast("network_update", data))

        handler = BroadcastLogHandler(log)
        logger = logging.getLogger("NetAnalyzer")
        logger.setLevel(logging.INFO)
        logger.addHandler(handler)
        service.report_callback = report
        service.progress_callback = lambda data: api.broadcaster.broadcast(
            "diagnosis_progress", data
        )
        engine.config_fetch_result_callback = api.broadcast_config_fetch_result
        try:
            await runner.setup()
            await web.TCPSite(runner, "127.0.0.1", 8080).start()
            webbrowser.open(f"http://127.0.0.1:8080/#token={api.DASHBOARD_TOKEN}")
            await service.run()
        finally:
            logger.removeHandler(handler)
            engine.config_fetch_result_callback = None
            for ws in tuple(api.broadcaster.clients):
                await ws.close()
            await runner.cleanup()
            await asyncio.gather(*pending, return_exceptions=True)


def cli():
    engine.cli(main)


if __name__ == "__main__":
    cli()
