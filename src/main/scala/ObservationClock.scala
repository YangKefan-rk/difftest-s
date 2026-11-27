package difftest

import chisel3._
import chisel3.util.experimental.BoringUtils

object ObservationClock {
  private[difftest] final class SourceContract {
    private var nextSourceId = 0

    def allocateSourceId(): Int = {
      require(nextSourceId < 256, "source-prefix producer catalog exceeds its 8-bit index")
      val id = nextSourceId
      nextSourceId += 1
      id
    }
  }

  private case class Source(
    cycle: UInt,
    hartId: Option[UInt],
    compactStores: Boolean,
    contract: Option[SourceContract],
  )
  private var source: Option[Source] = None

  private def scopedSource[T](scope: Source)(body: => T): T = {
    require(scope.cycle.getWidth == 64)
    val previous = source
    source = Some(scope)
    try body
    finally source = previous
  }

  def withSource[T](cycle: UInt)(body: => T): T =
    scopedSource(Source(cycle, None, false, None))(body)

  def withSource[T](
    cycle: UInt,
    hartId: UInt,
    useCompactStoreEvents: Boolean = false,
    emitSourcePrefixes: Boolean = false,
  )(body: => T): T = {
    require(hartId.getWidth > 0 && hartId.getWidth <= 8)
    val contract = Option.when(emitSourcePrefixes)(new SourceContract)
    scopedSource(Source(cycle, Some(hartId), useCompactStoreEvents, contract))(body)
  }

  private[difftest] def sourceContract: Option[SourceContract] = source.flatMap(_.contract)
  private[difftest] def stableHartId: Option[UInt] = source.flatMap(_.hartId).map(BoringUtils.bore(_))

  def hasSourcePrefixes: Boolean = sourceContract.isDefined
  def usesCompactStoreEvents: Boolean = source.exists(_.compactStores)

  def apply(): UInt = {
    val connected = source.getOrElse(throw new IllegalArgumentException("memory observation clock is not connected"))
    BoringUtils.bore(connected.cycle)
  }
}
