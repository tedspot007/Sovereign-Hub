# Use a slim Python image for a small, secure footprint
FROM python:3.12-slim

# Set the working directory
WORKDIR /app

# Install system dependencies for potential extensions
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install
# (We will generate requirements.txt in the next step)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the application
COPY . .

# Create the data directory
RUN mkdir -p /app/var/sovereign

# Expose the API port
EXPOSE 8700

# Start the application
CMD ["uvicorn", "backend.api.app:app", "--host", "0.0.0.0", "--port", "8700"]
