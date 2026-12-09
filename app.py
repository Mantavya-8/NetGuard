"""Compatibility entry point for existing NetGuard launches."""

import threading

from netguard import create_app

app = create_app()
worker = app.extensions["scan_worker"]
schedule_runner = app.extensions["schedule_runner"]


class _LegacyExecutor:
    """Compatibility shim for integrations that patched the old executor."""

    def submit(self, *_args, **_kwargs):
        return None


executor = _LegacyExecutor()


if __name__ == "__main__":
    worker.start()
    threading.Thread(target=schedule_runner.run, name="netguard-scheduler", daemon=True).start()
    app.run()
