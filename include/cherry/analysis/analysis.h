// Cherry - Static analysis passes: strings, packing, indicators.
#pragma once

#include "../core/types.h"
#include "../bin/binary.h"
#include "../cfg/cfg.h"
#include <vector>

namespace cherry::analysis {

struct StringHit {
    u64 address = 0;
    std::string value;
    std::size_t length = 0;
    bool ascii = true;
};

struct Indicator {
    std::string id;         // e.g. "PACKING.HIGH_ENTROPY"
    std::string severity;   // info | low | medium | high
    std::string message;
    std::string section;
};

struct Report {
    std::string path;
    bin::Format format;
    std::string formatName;
    std::string machineName;
    bool is64;
    u64 entry;
    u64 imageBase;

    std::vector<bin::Section> sections;
    std::vector<bin::Import>  imports;
    std::vector<bin::Import>  exports;
    std::vector<StringHit>    strings;
    std::vector<Indicator>    indicators;

    // Entropy per section (name -> bits/byte)
    std::vector<std::pair<std::string, double>> sectionEntropy;

    std::size_t functionCount = 0;
    std::size_t instructionCount = 0;
    std::size_t blockCount = 0;
};

// Extract ASCII/UTF-16 strings of at least `minLen` characters.
std::vector<StringHit> extractStrings(const bin::Binary& bin, std::size_t minLen = 4);

// Compute packing / obfuscation indicators from entropy + section layout.
std::vector<Indicator> detectPacking(const bin::Binary& bin,
                                     const std::vector<std::pair<std::string,double>>& entropy);

// Full analysis pipeline producing a Report.
Report analyze(const bin::Binary& bin, std::size_t maxStrings = 4096);

} // namespace cherry::analysis
