#include "processingunit.h"

#include "cudaexception.h"

#include <limits>
#include <map>
#include <mutex>
#include <sstream>
#include <vector>
#ifndef NDEBUG
#include <iostream>
#endif

namespace argon2 {
namespace cuda {

static void setCudaDevice(int deviceIndex)
{
    int currentIndex = -1;
    CudaException::check(cudaGetDevice(&currentIndex));
    if (currentIndex != deviceIndex) {
        CudaException::check(cudaSetDevice(deviceIndex));
    }
}

static bool isPowerOfTwo(std::uint32_t x)
{
    return (x & (x - 1)) == 0;
}

static std::vector<std::uint32_t> collectJobsPerBlockCandidates(
        std::uint32_t maxJobsPerBlock, std::uint32_t lanesPerBlock)
{
    static const std::uint32_t threadsPerLane = 32;
    static const std::uint32_t maxThreadsPerBlock = 1024;
    std::uint32_t threadBound = maxThreadsPerBlock / (threadsPerLane * lanesPerBlock);
    if (threadBound == 0) {
        threadBound = 1;
    }

    std::vector<std::uint32_t> candidates;
    for (std::uint32_t jpb = 1; jpb <= maxJobsPerBlock && jpb <= threadBound; jpb++) {
        if (maxJobsPerBlock % jpb == 0) {
            candidates.push_back(jpb);
        }
    }
    if (candidates.empty()) {
        candidates.push_back(1);
    }
    return candidates;
}

static std::string buildTuningKey(
        int deviceIndex,
        argon2::Type type,
        argon2::Version version,
        std::uint32_t passes,
        std::uint32_t lanes,
        std::uint32_t segmentBlocks,
        std::size_t batchSize,
        bool bySegment,
        bool precomputeRefs)
{
    std::ostringstream oss;
    oss << deviceIndex << '|'
        << static_cast<int>(type) << '|'
        << static_cast<int>(version) << '|'
        << passes << '|'
        << lanes << '|'
        << segmentBlocks << '|'
        << batchSize << '|'
        << (bySegment ? 1 : 0) << '|'
        << (precomputeRefs ? 1 : 0);
    return oss.str();
}

ProcessingUnit::ProcessingUnit(
        const ProgramContext *programContext, const Argon2Params *params,
        const Device *device, std::size_t batchSize, bool bySegment,
        bool precomputeRefs)
    : programContext(programContext), params(params), device(device),
      runner(programContext->getArgon2Type(),
             programContext->getArgon2Version(), params->getTimeCost(),
             params->getLanes(), params->getSegmentBlocks(), batchSize,
             bySegment, precomputeRefs),
      bestLanesPerBlock(runner.getMinLanesPerBlock()),
      bestJobsPerBlock(runner.getMinJobsPerBlock()),
      inputHostBuffer(params->getLanes() * 2 * ARGON2_BLOCK_SIZE * batchSize),
      outputHostBuffer(params->getLanes() * ARGON2_BLOCK_SIZE * batchSize)
{
    setCudaDevice(device->getDeviceIndex());

    /* pre-fill first blocks with pseudo-random data: */
    for (std::size_t i = 0; i < batchSize; i++) {
        setPassword(i, NULL, 0);
    }

    static std::mutex tuningCacheMutex;
    static std::map<std::string, std::pair<std::uint32_t, std::uint32_t>> tuningCache;

    auto tuningKey = buildTuningKey(
            device->getDeviceIndex(),
            programContext->getArgon2Type(),
            programContext->getArgon2Version(),
            params->getTimeCost(),
            params->getLanes(),
            params->getSegmentBlocks(),
            batchSize,
            bySegment,
            precomputeRefs);
    {
        std::lock_guard<std::mutex> lock(tuningCacheMutex);
        auto it = tuningCache.find(tuningKey);
        if (it != tuningCache.end()) {
            bestLanesPerBlock = it->second.first;
            bestJobsPerBlock = it->second.second;
            return;
        }
    }

    if (runner.getMaxLanesPerBlock() > runner.getMinLanesPerBlock()
            && isPowerOfTwo(runner.getMaxLanesPerBlock())) {
#ifndef NDEBUG
        std::cerr << "[INFO] Tuning lanes per block..." << std::endl;
#endif

        float bestTime = std::numeric_limits<float>::infinity();
        for (std::uint32_t lpb = 1; lpb <= runner.getMaxLanesPerBlock();
             lpb *= 2)
        {
            float time;
            try {
                runner.run(lpb, bestJobsPerBlock);
                time = runner.finish();
            } catch(CudaException &ex) {
#ifndef NDEBUG
                std::cerr << "[WARN]   CUDA error on " << lpb
                          << " lanes per block: " << ex.what() << std::endl;
#endif
                break;
            }

#ifndef NDEBUG
            std::cerr << "[INFO]   " << lpb << " lanes per block: "
                      << time << " ms" << std::endl;
#endif

            if (time < bestTime) {
                bestTime = time;
                bestLanesPerBlock = lpb;
            }
        }
#ifndef NDEBUG
        std::cerr << "[INFO] Picked " << bestLanesPerBlock
                  << " lanes per block." << std::endl;
#endif
    }

    /* Only tune jobs per block if we hit maximum lanes per block: */
    if (bestLanesPerBlock == runner.getMaxLanesPerBlock()
            && runner.getMaxJobsPerBlock() > runner.getMinJobsPerBlock()) {
#ifndef NDEBUG
        std::cerr << "[INFO] Tuning jobs per block..." << std::endl;
#endif

        float bestTime = std::numeric_limits<float>::infinity();
        auto jobCandidates = collectJobsPerBlockCandidates(
                runner.getMaxJobsPerBlock(), bestLanesPerBlock);
        for (std::uint32_t jpb : jobCandidates)
        {
            float time;
            try {
                runner.run(bestLanesPerBlock, jpb);
                time = runner.finish();
            } catch(CudaException &ex) {
#ifndef NDEBUG
                std::cerr << "[WARN]   CUDA error on " << jpb
                          << " jobs per block: " << ex.what() << std::endl;
#endif
                break;
            }

#ifndef NDEBUG
            std::cerr << "[INFO]   " << jpb << " jobs per block: "
                      << time << " ms" << std::endl;
#endif

            if (time < bestTime) {
                bestTime = time;
                bestJobsPerBlock = jpb;
            }
        }
#ifndef NDEBUG
        std::cerr << "[INFO] Picked " << bestJobsPerBlock
                  << " jobs per block." << std::endl;
#endif
    }

    {
        std::lock_guard<std::mutex> lock(tuningCacheMutex);
        tuningCache[tuningKey] = std::make_pair(bestLanesPerBlock, bestJobsPerBlock);
    }
}

void ProcessingUnit::setPassword(std::size_t index, const void *pw,
                                 std::size_t pwSize)
{
    std::size_t size = params->getLanes() * 2 * ARGON2_BLOCK_SIZE;
    auto buffer = inputHostBuffer.data();
    params->fillFirstBlocks(buffer, pw, pwSize,
                            programContext->getArgon2Type(),
                            programContext->getArgon2Version());
    runner.writeInputMemory(index, buffer);
}

void ProcessingUnit::setPasswordsBatch(const void * const *passwords,
                                       const std::size_t *passwordSizes,
                                       std::size_t count)
{
    std::size_t jobSize = params->getLanes() * 2 * ARGON2_BLOCK_SIZE;
    for (std::size_t index = 0; index < count; index++) {
        auto *dst = inputHostBuffer.data() + index * jobSize;
        const void *pw = passwords[index];
        std::size_t pwSize = passwordSizes[index];
        params->fillFirstBlocks(dst, pw, pwSize,
                                programContext->getArgon2Type(),
                                programContext->getArgon2Version());
        runner.writeInputMemory(index, dst);
    }
}

void ProcessingUnit::getHash(std::size_t index, void *hash)
{
    std::size_t size = params->getLanes() * ARGON2_BLOCK_SIZE;
    auto buffer = outputHostBuffer.data();
    runner.readOutputMemory(index, buffer);
    params->finalize(hash, buffer);
}

void ProcessingUnit::getHashesBatch(void *hashes, std::size_t hashStride,
                                    std::size_t count)
{
    std::size_t jobSize = params->getLanes() * ARGON2_BLOCK_SIZE;
    auto *base = static_cast<std::uint8_t *>(hashes);
    for (std::size_t index = 0; index < count; index++) {
        auto *src = outputHostBuffer.data() + index * jobSize;
        runner.readOutputMemory(index, src);
        auto *dst = base + index * hashStride;
        params->finalize(dst, src);
    }
}

void ProcessingUnit::beginProcessing()
{
    setCudaDevice(device->getDeviceIndex());
    runner.run(bestLanesPerBlock, bestJobsPerBlock);
}

void ProcessingUnit::endProcessing()
{
    runner.finish();
}

} // namespace cuda
} // namespace argon2
