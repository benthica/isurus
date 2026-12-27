FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04
RUN git clone --depth 1 https://github.com/benthica/isurus.git isurus
WORKDIR $SRC/isurus
COPY build.sh $SRC/
