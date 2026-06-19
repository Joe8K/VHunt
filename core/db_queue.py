"""
Single-writer DB queue — eliminates all SQLite lock conflicts.
All writes go through one thread, reads are unrestricted.
"""
import sqlite3, queue, threading, time, logging

DB_PATH = '/opt/vhunt/data/vhunt.db'
_write_queue = queue.Queue()
_log = logging.getLogger(__name__)

def _writer_thread():
    """Single background thread that processes all DB writes."""
    while True:
        try:
            func, args, kwargs, result_event, result_holder = _write_queue.get(timeout=1)
            try:
                conn = sqlite3.connect(DB_PATH, timeout=60)
                conn.execute('PRAGMA journal_mode=WAL')
                conn.execute('PRAGMA busy_timeout=30000')
                conn.row_factory = sqlite3.Row
                result_holder['result'] = func(conn, *args, **kwargs)
                conn.commit()
                conn.close()
            except Exception as e:
                result_holder['error'] = e
                _log.error(f'[DBQueue] Write error: {e}')
            finally:
                result_event.set()
                _write_queue.task_done()
        except queue.Empty:
            continue

# Start writer thread
_thread = threading.Thread(target=_writer_thread, daemon=True)
_thread.start()

def queued_write(func, *args, timeout=60, **kwargs):
    """Submit a write operation to the queue and wait for result."""
    result_holder = {}
    result_event = threading.Event()
    _write_queue.put((func, args, kwargs, result_event, result_holder))
    result_event.wait(timeout=timeout)
    if 'error' in result_holder:
        raise result_holder['error']
    return result_holder.get('result')

def get_db():
    """Get a read-only connection (no queue needed for reads)."""
    conn = sqlite3.connect(DB_PATH, timeout=60)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA busy_timeout=30000')
    conn.row_factory = sqlite3.Row
    return conn
