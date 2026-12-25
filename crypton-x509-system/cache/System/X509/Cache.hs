module System.X509.Cache (
    Cache,
    newCache,
    cached,
) where

import Control.Concurrent.MVar
import Control.Exception (evaluate)
import Data.Word (Word64)
import Data.X509.CertificateStore

-- | A store and when it was loaded, in nanoseconds.
newtype Cache = Cache (MVar (Maybe (Word64, CertificateStore)))

newCache :: IO Cache
newCache = Cache <$> newMVar Nothing

-- | The store in the cache if it is younger than the lifetime.  Otherwise
-- it is loaded, by one thread while the others wait.  Neither a failure
-- nor an empty store is kept.
cached
    :: Cache
    -> Word64
    -- ^ Lifetime in nanoseconds
    -> IO Word64
    -- ^ Monotonic clock in nanoseconds
    -> IO CertificateStore
    -> IO CertificateStore
cached (Cache var) lifetime getNow load = modifyMVar var $ \entry -> do
    now <- getNow
    case entry of
        Just (loaded, store) | now - loaded < lifetime -> return (entry, store)
        _ -> do
            store <- load
            -- Decoding here, not in each of the threads which use it.
            n <- evaluate $ length $ listCertificates store
            return (if n == 0 then Nothing else Just (now, store), store)
