# Python 3.14.4, the version ReconGraph is tested with. The digest pins the exact image.
ARG PYTHON_IMAGE=python:3.14.4-slim@sha256:2ca02f32b4d9d893863367ce07ec1972819f476dd38d8612f2a9cb6a41cbb727

FROM ${PYTHON_IMAGE} AS builder
WORKDIR /src
RUN pip install --no-cache-dir setuptools==84.2.1
# Dependencies at the versions in requirements-lock.txt. drain3 is published only as source and is built here;
# every other dependency must be a published wheel.
COPY requirements-lock.txt ./
RUN pip wheel --no-cache-dir --no-deps --no-build-isolation --only-binary=:all: --no-binary=drain3 \
      --wheel-dir /wheels -r requirements-lock.txt
COPY pyproject.toml README.md LICENSE ./
COPY recongraph/ ./recongraph/
RUN pip wheel --no-cache-dir --no-deps --no-build-isolation --wheel-dir /wheels .

FROM ${PYTHON_IMAGE}
COPY --from=builder /wheels /tmp/wheels
RUN pip install --no-cache-dir --no-index --find-links /tmp/wheels recongraph && rm -rf /tmp/wheels

# No Sigma rules are bundled: mount a rules folder and pass it with -r.
WORKDIR /app/data
ENTRYPOINT ["recongraph"]
