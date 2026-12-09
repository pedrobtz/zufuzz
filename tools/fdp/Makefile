# Builds tools/fdp/driver: src/fdp.c and src/counters.c without R
# (ZUFUZZ_CORE_ONLY), against LLVM's FuzzedDataProvider.h and a model of
# the counters. Each source is compiled on its own, as Mull needs, and the
# two cores with malloc, calloc and free renamed to the hooks in alloc.c.
#
#   make -C tools/fdp driver && tools/fdp/driver
#   make -C tools/fdp driver CC="$MULL_CC" CFLAGS= RUNS=20000   # mutation.yaml
CC ?= cc
CXX ?= c++
CFLAGS ?= -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined
CXXFLAGS ?= -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined
CPPFLAGS += -DZUFUZZ_CORE_ONLY -I../../src -I.
HOOKS := -Dmalloc=zf_test_malloc -Dcalloc=zf_test_calloc -Dfree=zf_test_free
ifneq ($(RUNS),)
RUNS_FLAG := -DZF_FDP_RUNS=$(RUNS)
endif
OBJS := driver.o alloc.o fdp.o counters.o

driver: $(OBJS)
	$(CXX) $(CXXFLAGS) $(OBJS) -o $@ $(LDFLAGS)

driver.o: driver.cpp check.h FuzzedDataProvider.h ../../src/zufuzz_core.h
	$(CXX) $(CPPFLAGS) $(RUNS_FLAG) $(CXXFLAGS) -c driver.cpp -o $@
alloc.o: alloc.c
	$(CC) $(CFLAGS) -c alloc.c -o $@
fdp.o: ../../src/fdp.c ../../src/zufuzz_core.h
	$(CC) $(CPPFLAGS) $(HOOKS) $(CFLAGS) -c ../../src/fdp.c -o $@
counters.o: ../../src/counters.c ../../src/zufuzz_core.h
	$(CC) $(CPPFLAGS) $(HOOKS) $(CFLAGS) -c ../../src/counters.c -o $@

clean:
	rm -f driver $(OBJS)
	rm -rf driver.dSYM

.PHONY: clean
