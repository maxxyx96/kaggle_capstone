# Use the official Docker Hub Python 3.12 slim trixie base image
FROM python:3.12-slim-trixie

# Prevent Python from writing pyc files to disk
ENV PYTHONDONTWRITEBYTECODE=1

# Prevent Python from buffering stdout/stderr
ENV PYTHONUNBUFFERED=1

# Set the default port for hosting environments
ENV PORT=5000

# Set target directory
WORKDIR /app

# Install basic diagnostic tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy and install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY . .

# Expose the application port
EXPOSE 5000

# Run with Gunicorn using the config file
CMD ["gunicorn", "--config", "gunicorn.conf.py", "app:app"]
