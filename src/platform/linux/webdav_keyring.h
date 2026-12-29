#pragma once
#include <string>

namespace WebDavKeyring {
bool Lookup(const std::string& scope, std::string& value);
bool Store(const std::string& scope, const std::string& value);
}
