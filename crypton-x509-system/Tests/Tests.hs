module Main (main) where

import Control.Concurrent
import Control.Exception
import Control.Monad
import Data.IORef
import Data.X509.CertificateStore
import System.X509
import System.X509.Cache
import Test.Tasty
import Test.Tasty.HUnit

main :: IO ()
main = do
    system <- getSystemCertificateStore
    defaultMain $
        testGroup
            "cache"
            [ testCase "the system store is the same when cached" $
                replicateM_ 2 $ do
                    store <- getCachedSystemCertificateStore
                    listCertificates store @?= listCertificates system
            , testCase "loads again only after the lifetime" $ do
                (count, load) <- counting $ return system
                clock <- newIORef 1000
                cache <- newCache
                let get = void $ cached cache 100 (readIORef clock) load
                    at t n = writeIORef clock t >> get >> readIORef count >>= (@?= n)
                at 1000 1
                at 1099 1
                at 1100 2
                at 1199 2
                at 1200 3
            , testCase "loads once for threads at once" $ do
                (count, load) <- counting $ threadDelay 50000 >> return system
                cache <- newCache
                dones <- replicateM 10 $ do
                    done <- newEmptyMVar
                    void $ forkIO $ cached cache 100 (return 0) load >>= putMVar done
                    return done
                stores <- mapM takeMVar dones
                forM_ stores $ \s -> listCertificates s @?= listCertificates system
                readIORef count >>= (@?= 1)
            , testCase "does not keep an empty store" $ do
                (count, load) <- counting $ return mempty
                cache <- newCache
                replicateM_ 2 $ cached cache 100 (return 0) load
                readIORef count >>= (@?= 2)
            , testCase "does not keep a failure" $ do
                (count, load) <- counting $ ioError $ userError "load"
                cache <- newCache
                replicateM_ 2 $ do
                    r <- try $ cached cache 100 (return 0) load
                    either (\e -> const True (e :: IOException)) (const False) r @? "no failure"
                store <- cached cache 100 (return 0) $ return system
                listCertificates store @?= listCertificates system
                readIORef count >>= (@?= 2)
            ]
  where
    counting act = do
        ref <- newIORef (0 :: Int)
        return (ref, atomicModifyIORef' ref (\n -> (n + 1, ())) >> act)
