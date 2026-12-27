FROM python:3.12-slim AS build

# cffi, which the encryption needs, has no prebuilt wheel for arm/v7
RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc libc6-dev libffi-dev

WORKDIR /app

COPY pyproject.toml .
COPY bt_proxy/ bt_proxy/

RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        bluez \
        dbus \
        libdbus-1-3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /install /usr/local

WORKDIR /app

EXPOSE 6053

ENTRYPOINT ["bt-proxy"]
