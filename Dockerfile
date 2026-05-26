FROM python:3.9-slim

WORKDIR /app

# Install networking tools required for ARP manipulation and sniffing
RUN apt-get update && apt-get install -y \
    iproute2 \
    tcpdump \
    arping \
    iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

CMD ["tail", "-f", "/dev/null"]
