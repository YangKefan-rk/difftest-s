/***************************************************************************************
 * Copyright (c) 2024 Institute of Computing Technology, Chinese Academy of Sciences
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

package difftest.util

import difftest.{DifftestBundle, DifftestModule}
import difftest.common.FileControl
import org.json4s.DefaultFormats
import org.json4s.native._

case class BundleProfile(
  className: String,
  classArgs: Map[String, Any],
  delay: Int,
)

case class DifftestProfile(
  cpu: String,
  numCores: Int,
  bundles: Seq[BundleProfile],
) {
  def toJsonString: String = Serialization.writePretty(this)(DefaultFormats)
}

object DifftestProfile {
  def fromBundles(cpu: String, bundles: Seq[(DifftestBundle, Int)]): DifftestProfile = {
    val numCores = bundles.count(_._1.isUniqueIdentifier)
    // Note: numCores may be 0 when difftest interfaces are not connected
    require(numCores == 0 || bundles.length % numCores == 0, "cannot create the profile if cores are not symmetric")
    val nBundles = if (numCores > 0) bundles.length / numCores else 0
    val bundleProfiles = bundles.take(nBundles).map { case (b, d) => BundleProfile.fromBundle(b, d) }
    DifftestProfile(cpu, numCores, bundleProfiles)
  }
}

object BundleProfile {
  def fromBundle(bundle: DifftestBundle, delay: Int): BundleProfile = {
    BundleProfile(bundle.getClass.getName, bundle.classArgs, delay)
  }
}

object Profile {
  def generateJson(cpu: String, bundles: Seq[(DifftestBundle, Int)], profileName: String = "difftest"): Unit = {
    val difftestProfile = DifftestProfile.fromBundles(cpu, bundles)
    FileControl.write(Seq(difftestProfile.toJsonString), s"${profileName}_profile.json")
  }

  // This function generates the json profile for current DiffTest interfaces.
  def generateJson(cpu: String): Unit = {
    val bundles = DifftestModule.get_current_interfaces()
    generateJson(cpu, bundles)
  }
}
