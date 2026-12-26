// Cherry - Report rendering (Markdown / JSON).
#pragma once

#include "../analysis/analysis.h"
#include <string>

namespace cherry::report {

std::string toMarkdown(const analysis::Report& r);
std::string toJson(const analysis::Report& r);
std::string toText(const analysis::Report& r);

} // namespace cherry::report
