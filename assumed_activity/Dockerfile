# Install only architecture-independent wheels on the chosen native builder.
ARG DEPENDENCY_PLATFORM=linux/amd64
ARG DEPENDENCY_IMAGE=python:3.15-alpine@sha256:126f2210ebec7ff8255c04c07ffe01d28b3bbce1bad53db9eb07291d26515b42
FROM --platform=${DEPENDENCY_PLATFORM} ${DEPENDENCY_IMAGE} AS dependencies
WORKDIR /app
COPY requirements.txt requirements-public.txt /app/
COPY assumed_activity/requirements.txt /app/assumed_activity/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: \
    --platform any --target /dependencies -r /app/assumed_activity/requirements.txt

FROM --platform=linux/amd64 python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b
WORKDIR /app
COPY --from=dependencies /dependencies/ /opt/python-dependencies/
COPY ruview_http.py ./
COPY scripts/transport_security.py /app/scripts/transport_security.py
COPY assumed_activity/ /app/assumed_activity/
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/opt/python-dependencies
EXPOSE 5017
ENTRYPOINT ["python", "-m", "assumed_activity"]
