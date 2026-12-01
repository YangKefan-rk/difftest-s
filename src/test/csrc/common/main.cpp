/***************************************************************************************
* Copyright (c) 2020-2023 Institute of Computing Technology, Chinese Academy of Sciences
* Copyright (c) 2020-2022 Peng Cheng Laboratory
*
* DiffTest is licensed under Mulan PSL v2.
* You can use this software according to the terms and conditions of the Mulan PSL v2.
* You may obtain a copy of Mulan PSL v2 at:
*          http://license.coscl.org.cn/MulanPSL2
*
* THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
* EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
* MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
*
* See the Mulan PSL v2 for more details.
***************************************************************************************/

#include "common.h"

#if defined(VERILATOR) || defined(GSIM)
#include "emu.h"

int main(int argc, const char *argv[]) {
  common_init_without_assertion(argv[0]);

  // initialize the design-under-test (DUT)
  auto emu = new Emulator(argc, argv);

  // allow assertions only after DUT resets
  common_enable_assert();

  // main simulation loop
  while (!emu->is_finished()) {
    emu->tick();
  }
  bool is_good = emu->is_good();
  delete emu;

  common_finish();
  return !is_good;
}
#endif // VERILATOR || GSIM
