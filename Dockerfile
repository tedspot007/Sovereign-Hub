# Use a stable, slim Python image for maximum reliability
FROM python:3.11-slim

# Set environment variables to prevent Python from buffering logs
# This ensures we see every crash report instantly in the Railway console
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# Set the working directory
WORKDIR /app

# Install system dependencies for psycopg2 (Postgres driver)
RUN apt-get update && apt-get install -y \
    build-essential \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first to leverage Docker cache
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the application
COPY . .

# Create the /tmp folder explicitly (though it usually exists)
RUN mkdir -p /tmp

# Expose the port
EXPOSE 8000

# The absolute start command
# We use the root-level run.py which we already hardened
CMD ["python", "run.py"]
