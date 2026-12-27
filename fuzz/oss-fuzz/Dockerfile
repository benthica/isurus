FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y make
RUN git clone --depth 1 https://github.com/benthica/isurus.git isurus
WORKDIR $SRC/isurus
COPY build.sh $SRC/
