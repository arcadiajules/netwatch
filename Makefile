# netwatch makefile
# needs libpcap on linux (apt install libpcap-dev)
# needs npcap SDK on windows (good luck lol)

CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2
LDFLAGS = -lpcap -lpthread

SRC_DIR = src
INC_DIR = include
BUILD_DIR = build

SOURCES = $(wildcard $(SRC_DIR)/*.cpp)
OBJECTS = $(SOURCES:$(SRC_DIR)/%.cpp=$(BUILD_DIR)/%.o)

TARGET = netwatch

# on macos, pcap is in a different place because apple
UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
    CXXFLAGS += -I/usr/local/opt/libpcap/include
    LDFLAGS += -L/usr/local/opt/libpcap/lib
endif

.PHONY: all clean debug

all: $(BUILD_DIR) $(TARGET)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.cpp $(INC_DIR)/netwatch.h
	$(CXX) $(CXXFLAGS) -I$(INC_DIR) -c $< -o $@

$(TARGET): $(OBJECTS)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

# demo build without libpcap (parser only, no live capture)
demo: CXXFLAGS += -DNO_PCAP
demo: LDFLAGS = -lpthread
demo: clean all

debug: CXXFLAGS += -g -DDEBUG -fsanitize=address
debug: LDFLAGS += -fsanitize=address
debug: clean all

clean:
	rm -rf $(BUILD_DIR) $(TARGET)
