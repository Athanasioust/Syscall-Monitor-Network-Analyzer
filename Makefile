CC=gcc
CFLAGS=-Wall -O2
LIBS=-lssl -lcrypto

all: monitor

monitor: monitor.c
	$(CC) $(CFLAGS) monitor.c -o monitor $(LIBS)

clean:
	rm -f monitor
