# Gunicorn configuration file for production hosting
import os
import multiprocessing

# Port binding
port = os.environ.get('PORT', '5000')
bind = f"0.0.0.0:{port}"

# Worker processes (2-4 per CPU core)
workers = int(os.environ.get('WEB_CONCURRENCY', multiprocessing.cpu_count() * 2 + 1))
threads = int(os.environ.get('WEB_THREADS', '4'))

# Timeout settings
timeout = int(os.environ.get('TIMEOUT', '120'))
keepalive = 2

# Logging configurations
accesslog = '-'
errorlog = '-'
loglevel = 'info'
