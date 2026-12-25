{-# LANGUAGE CPP #-}

-- |
-- Module      : System.X509
-- License     : BSD-style
-- Maintainer  : Vincent Hanquez <vincent@snarc.org>
-- Stability   : experimental
-- Portability : good
module System.X509 (
    getSystemCertificateStore,
    getCachedSystemCertificateStore,
) where

import Data.X509.CertificateStore (CertificateStore)
import GHC.Clock (getMonotonicTimeNSec)
import System.IO.Unsafe (unsafePerformIO)
import System.X509.Cache

#if defined(WINDOWS)
import System.X509.Win32
#elif defined(MACOSX)
import System.X509.MacOS
#else
import System.X509.Unix
#endif

-- | Like 'getSystemCertificateStore', but the store is loaded once and
-- shared in the process for an hour.  Changes of the system store, or of
-- the environment variables which replace it, are noticed after that.
--
-- This is for clients which make many connections, since loading the
-- store may take 0.1 second.
--
-- @since 1.10.3
getCachedSystemCertificateStore :: IO CertificateStore
getCachedSystemCertificateStore =
    cached systemCache oneHour getMonotonicTimeNSec getSystemCertificateStore
  where
    oneHour = 60 * 60 * 1000000000

systemCache :: Cache
systemCache = unsafePerformIO newCache
{-# NOINLINE systemCache #-}
