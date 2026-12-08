# Install only architecture-independent wheels on the chosen native builder.
ARG DEPENDENCY_PLATFORM=linux/amd64
ARG DEPENDENCY_IMAGE=python:3.15-alpine@sha256:35fad10462b4c7729c6a7e79f902c0d33a0ca7e65c01fb44b0bb6dcbe1efe54a
FROM --platform=${DEPENDENCY_PLATFORM} ${DEPENDENCY_IMAGE} AS dependencies
WORKDIR /app
COPY requirements.txt requirements-public.txt /app/
COPY assumed_activity/requirements.txt /app/assumed_activity/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: \
    --platform any --target /dependencies -r /app/assumed_activity/requirements.txt

FROM --platform=linux/amd64 python:3.15-alpine@sha256:5958ff510401d845cd39ae2c4a56503425026b4a9b344d86df5454918adbee79
WORKDIR /app
COPY --from=dependencies /dependencies/ /opt/python-dependencies/
COPY ruview_http.py ./
COPY scripts/transport_security.py /app/scripts/transport_security.py
COPY assumed_activity/ /app/assumed_activity/
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/opt/python-dependencies
EXPOSE 5017
ENTRYPOINT ["python", "-m", "assumed_activity"]
