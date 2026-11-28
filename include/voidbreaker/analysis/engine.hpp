#pragma once
#include <voidbreaker/core/config.hpp>
#include <voidbreaker/core/types.hpp>
namespace vb::analysis {
ScanSummary run(const std::vector<std::filesystem::path>& files,
    const core::Config&, Backend);
}
