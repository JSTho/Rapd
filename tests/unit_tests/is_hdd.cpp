#include "common/util.h"
#include <cstdlib>
#include <iostream>
#include <string>
#include <gtest/gtest.h>
#include <boost/optional/optional_io.hpp> /* required to output boost::optional in assertions */

#if defined(__linux__)
TEST(is_hdd, rotational_drive) {
  const char *hdd = std::getenv("RAPIDLY_TEST_DEVICE_HDD");
  if (hdd == nullptr)
  {
    // Rapd's bundled gtest has no GTEST_SKIP
    std::cout << "No rotational disk device configured, skipping" << std::endl;
    return;
  }
  EXPECT_EQ(tools::is_hdd(hdd), boost::optional<bool>(true));
}

TEST(is_hdd, ssd) {
  const char *ssd = std::getenv("RAPIDLY_TEST_DEVICE_SSD");
  if (ssd == nullptr)
  {
    // Rapd's bundled gtest has no GTEST_SKIP
    std::cout << "No SSD device configured, skipping" << std::endl;
    return;
  }
  EXPECT_EQ(tools::is_hdd(ssd), boost::optional<bool>(false));
}

TEST(is_hdd, unknown_attrs) {
  EXPECT_EQ(tools::is_hdd("/dev/null"), boost::none);
}
#endif
TEST(is_hdd, stability)
{
  EXPECT_NO_THROW(tools::is_hdd(""));
}
