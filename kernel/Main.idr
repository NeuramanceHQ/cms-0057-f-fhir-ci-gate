module Main

import Data.String
import System
import System.File
import Cms0057Core

%default total

parseIntegerArg : String -> Maybe Integer
parseIntegerArg s = parseInteger s

parseBits8Arg : String -> Maybe Bits8
parseBits8Arg s =
  case parseInteger s of
    Nothing => Nothing
    Just n => if n >= 0 && n <= 255 then Just (cast n) else Nothing

selftestJson : String
selftestJson =
  let r1 = evaluatePriorAuthSlaInt 1 4320 1 0 1 1 0
      r2 = evaluatePriorAuthSlaInt 1 4321 1 0 1 1 0
      r3 = evaluatePriorAuthSlaInt 0 10080 2 1 1 1 0
      r4 = evaluatePriorAuthSlaInt 0 10081 1 0 1 1 0
      r5 = evaluatePriorAuthSlaInt 0 1200 2 0 1 1 0
      r6 = evaluatePriorAuthSlaInt 1 600 1 0 1 1 1
      r7 = evaluatePriorAuthSlaInt 1 600 1 0 0 1 0
      r8 = evaluateCms0057BatchInt 4 15 1 1 1 0 0 0 0 0 0 0 0
      r9 = evaluateCms0057BatchInt 4 7 1 1 1 0 0 0 0 0 0 0 0
      r10 = evaluateCms0057BatchInt 4 15 1 1 0 0 0 0 0 0 0 0 0
  in "{\"selftest\":[" ++ r1 ++ "," ++ r2 ++ "," ++ r3 ++ "," ++ r4 ++ "," ++ r5 ++ "," ++
     r6 ++ "," ++ r7 ++ "," ++ r8 ++ "," ++ r9 ++ "," ++ r10 ++ "]}"

parsePaArgs : List String -> Maybe String
parsePaArgs [uS, eS, oS, dS, pS, xS, phiS] = do
  u <- parseBits8Arg uS
  e <- parseIntegerArg eS
  o <- parseBits8Arg oS
  d <- parseBits8Arg dS
  p <- parseBits8Arg pS
  x <- parseBits8Arg xS
  phi <- parseBits8Arg phiS
  pure (evaluatePriorAuthSlaInt u e o d p x phi)
parsePaArgs _ = Nothing

parseBatchArgs : List String -> Maybe String
parseBatchArgs [aS, mS, rS, fS, auS, slS, deS, prS, phS, mSlS, mDeS, mPrS, mPhS] = do
  a <- parseIntegerArg aS
  m <- parseBits8Arg mS
  r <- parseBits8Arg rS
  f <- parseBits8Arg fS
  au <- parseBits8Arg auS
  sl <- parseIntegerArg slS
  de <- parseIntegerArg deS
  pr <- parseIntegerArg prS
  ph <- parseIntegerArg phS
  mSl <- parseIntegerArg mSlS
  mDe <- parseIntegerArg mDeS
  mPr <- parseIntegerArg mPrS
  mPh <- parseIntegerArg mPhS
  pure (evaluateCms0057BatchInt a m r f au sl de pr ph mSl mDe mPr mPh)
parseBatchArgs _ = Nothing

dispatchTokens : List String -> (Bool, String)
dispatchTokens ["selftest"] = (True, selftestJson)
dispatchTokens ("pa" :: rest) =
  case parsePaArgs rest of
    Just out => (True, out)
    Nothing => (False, "{\"error\":\"invalid_pa_args\"}")
dispatchTokens ("batch" :: rest) =
  case parseBatchArgs rest of
    Just out => (True, out)
    Nothing => (False, "{\"error\":\"invalid_batch_args\"}")
dispatchTokens _ =
  (False, "{\"error\":\"usage: cms0057-kernel <selftest|pa|batch> ...\"}")

stepStdin : IO Bool
stepStdin = do
  eof <- fEOF stdin
  if eof
    then pure False
    else do
      Right line <- fGetLine stdin
        | Left _ => pure False
      let trimmed = trim line
      if trimmed == ""
        then do
          eofAfter <- fEOF stdin
          pure (not eofAfter)
        else do
          let (_, out) = dispatchTokens (words trimmed)
          putStrLn out
          ignore (fflush stdout)
          pure True

repeatPow2 : Nat -> IO Bool -> IO Bool
repeatPow2 Z step = step
repeatPow2 (S k) step = do
  cont <- repeatPow2 k step
  if cont then repeatPow2 k step else pure False

main : IO ()
main = do
  args <- getArgs
  case args of
    [_, "--stdin-loop"] => ignore (repeatPow2 30 stepStdin)
    _ :: rest =>
      let (ok, out) = dispatchTokens rest
      in do
        putStrLn out
        if ok then pure () else exitWith (ExitFailure 2)
    [] => do
      putStrLn (snd (dispatchTokens []))
      exitWith (ExitFailure 2)
