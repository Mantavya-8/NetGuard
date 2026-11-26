from __future__ import annotations

from app import app, schedule_runner, worker


if __name__ == "__main__":
    worker.start()
    import threading
    threading.Thread(target=schedule_runner.run, name="netguard-scheduler", daemon=True).start()
    try:
        from waitress import serve
    except ImportError:
        app.run(host="127.0.0.1", port=5000, debug=False)
    else:
        serve(app, host="127.0.0.1", port=5000, threads=4)
