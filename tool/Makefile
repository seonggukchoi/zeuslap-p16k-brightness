p16k-brightness: p16k-brightness.m
	clang -Wall -O2 -fobjc-arc -framework Foundation -framework IOKit -F/System/Library/PrivateFrameworks -framework CoreDisplay -o $@ $<

clean:
	rm -f p16k-brightness

.PHONY: clean
